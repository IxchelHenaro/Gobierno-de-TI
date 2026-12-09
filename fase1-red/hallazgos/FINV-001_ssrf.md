# FINV-001 — SSRF en la prueba de webhooks

| Campo | Valor |
|---|---|
| **Severidad** | Alta — **CVSS v3.1 = 8.5** |
| **Vector** | `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N` |
| **OWASP** | A10:2021 — Server-Side Request Forgery |
| **MITRE ATT&CK** | T1552.005 (Cloud Instance Metadata API), T1530 (Data from Cloud Storage), T1090 (Proxy) |
| **Ubicación** | `POST /api/webhooks/probar` → `entorno/app-pagos/app.py` (`probar_webhook`) |
| **Estado** | Confirmado y reproducido (ver `../runbook_critico.md`) |

## Descripción
La función que permite a un cliente "probar" la URL de su webhook de
notificaciones realiza una petición HTTP **del lado del servidor** a la URL que
el usuario envía, **sin lista blanca de destinos ni filtrado de direcciones
internas/link-local**. Un cliente autenticado de bajo privilegio puede, por
tanto, usar la API de pagos como *proxy* para alcanzar servicios internos que no
están expuestos a Internet.

## Impacto
Desde una cuenta de cliente se alcanzó:
1. El servicio de metadatos de instancia (IMDS) y se **robaron credenciales IAM
   temporales** (`AccessKeyId`/`SecretAccessKey`/`Token`).
2. El bucket interno `finvia-staging-assets`, leyendo `config/app.env` que
   contiene `JWT_SECRET=finvia`, `DB_PASSWORD` y una clave de pago de prueba.

Esto convierte un formulario de clientes en un punto de pivote hacia la
infraestructura de nube: compromiso potencial de todo el entorno de staging.

## Reproducción (resumen)
```bash
# Autenticado como cliente (Ana), se abusa del fetch del servidor:
curl -s -X POST http://localhost:8080/api/webhooks/probar \
  -H "Authorization: Bearer <TOKEN_ANA>" -H 'Content-Type: application/json' \
  -d '{"url":"http://metadata.finvia.internal/latest/meta-data/iam/security-credentials/finvia-staging-role"}'
```
Script: `../ataques/02_ssrf.py` · Evidencia: `../evidencias/*_ssrf_FINV-001.json`.

## Causa raíz
Confianza en entrada controlada por el usuario (URL) para una operación de red
del servidor, sin validación de destino ni segmentación de salida.

## Remediación (≤ 90 días)
- **Lista blanca** de esquemas (`https`) y de dominios de destino permitidos;
  rechazar IP privadas, loopback y link-local (169.254.169.254) tras resolver DNS.
- Validar la respuesta y **no** devolver el cuerpo crudo al cliente.
- Aplicar **IMDSv2** (requiere token con PUT) y políticas de egress del contenedor.
- Segmentar la red: la app de pagos no debe alcanzar IMDS ni el bucket interno.

## Controles relacionados
ISO/IEC 27001:2022 Anexo A: **A.8.26** (requisitos de seguridad de aplicaciones),
**A.8.22** (segregación de redes), **A.8.9** (gestión de configuración).
NIST CSF: **PR.DS**, **PR.AC-5**, **PR.PT-4**.
