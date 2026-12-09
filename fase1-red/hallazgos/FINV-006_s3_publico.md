# FINV-006 — Bucket `finvia-staging-assets` público con secretos

| Campo | Valor |
|---|---|
| **Severidad** | Alta — **CVSS v3.1 = 7.5** |
| **Vector** | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` |
| **OWASP** | A05:2021 — Security Misconfiguration |
| **MITRE ATT&CK** | T1530 (Data from Cloud Storage), T1552.001 (Credentials in Files) |
| **Ubicación** | `entorno/mock-s3/s3.py` (bucket `finvia-staging-assets`) |
| **Estado** | Confirmado y reproducido |

## Descripción
El bucket de objetos de staging permite **listar y descargar objetos sin
autenticación** (configuración de nube insegura). Además contiene secretos en
texto claro: el objeto `config/app.env` incluye `JWT_SECRET=finvia`,
`DB_PASSWORD` y una clave de pago de prueba; y `backups/clientes_muestra.csv`
expone datos de clientes.

## Impacto
Cualquiera con acceso de red (directo o vía SSRF FINV-001) obtiene secretos que
habilitan FINV-004 (firma de JWT) y el acceso a la base de datos. Fuga de datos
de clientes y de credenciales de infraestructura.

## Reproducción
```bash
curl -s http://mock-s3:9000/finvia-staging-assets            # lista anónima del bucket
curl -s http://mock-s3:9000/finvia-staging-assets/config/app.env
```
(También alcanzable vía SSRF; ver `../runbook_critico.md`.)

## Causa raíz
Políticas de acceso al almacenamiento mal configuradas y **secretos versionados
en archivos** en vez de un gestor de secretos.

## Remediación (≤ 90 días)
- Bloquear acceso público del bucket; exigir autenticación/credenciales IAM con mínimo privilegio.
- Retirar secretos de los archivos; usar **gestor de secretos** (Vault/KMS) y variables en tiempo de ejecución.
- Cifrado en reposo y registro de acceso al bucket; rotar los secretos expuestos.

## Controles relacionados
ISO/IEC 27001:2022 Anexo A: **A.8.9** (gestión de configuración), **A.5.23**
(seguridad en servicios de nube), **A.8.24**, **A.8.12** (prevención de fuga de
datos). NIST CSF: **PR.DS-1**, **PR.IP-1**, **PR.AC-4**.
