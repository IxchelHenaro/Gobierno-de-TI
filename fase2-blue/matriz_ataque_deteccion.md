# Matriz de trazabilidad ataque ↔ detección (rojo ↔ azul)

Cada técnica de la Fase 1 tiene su intento de detección en la Fase 2. Resultados
**verificados en vivo**: se corrieron los ataques y luego el SIEM en lote
(`docker compose run --rm siem python detector.py --once`), obteniendo **17
alertas** que cubren el 100 % de las técnicas ejecutadas.

| # | Ataque (Fase 1) | Hallazgo | Técnica ATT&CK | Evento en log | Regla SIEM / Sigma | Severidad | Detectado |
|---|-----------------|----------|----------------|---------------|--------------------|-----------|:---------:|
| 1 | Reconocimiento de superficie | — | T1595 / TA0043 | `http_access` | (telemetría base) | info | ✔ (log) |
| 2 | IDOR — acceso a datos ajenos | FINV-002 | T1190 | `acceso_recurso` (owner_match=false, 200) | `R-IDOR-001` / `finvia_idor_acceso_ajeno` | Alta | ✔ (6) |
| 3 | IDOR — barrido de identificadores | FINV-002 | T1087 | `acceso_recurso` (owner_match=false) | `R-IDOR-002` / `finvia_idor_enumeracion` | Alta | ✔ (1) |
| 4 | SSRF → metadata / destino interno | FINV-001 | T1190, T1090 | `webhook_test` (ssrf_interno=true) | `R-SSRF-001` / `finvia_ssrf_metadata` | Alta | ✔ (4) |
| 5 | SSRF → robo de credenciales IAM | FINV-001 | **T1552.005** | `metadata_access` (credenciales_iam) | `R-SSRF-001` / `finvia_ssrf_metadata` | **Crítica** | ✔ (1) |
| 6 | SSRF/anónimo → listar bucket | FINV-006 | T1530 | `s3_access` (list, autenticado=false) | `R-S3-001` / `finvia_s3_enum` | Media | ✔ (1) |
| 7 | Fuerza bruta de login | FINV-003 | T1110.001 | `auth_login` (resultado=fallo) | `R-BRUTE-001` / `finvia_auth_bruteforce` | Alta | ✔ (1) |
| 8 | Login exitoso tras ráfaga (compromiso) | FINV-003 | T1110.004 | `auth_login` (exito tras fallos) | `R-BRUTE-002` / `finvia_auth_bruteforce` | **Crítica** | ✔ (1) |
| 9 | JWT forjado alg=none aceptado | FINV-004 | **T1550** | `jwt_anomalia` (alg_none, aceptado) | `R-JWT-001` / `finvia_jwt_tampering` | **Crítica** | ✔ (1) |
| 10 | Escalada → export administrativo | FINV-005 | T1078, T1548 | `acceso_admin` (autorizado=true) | `R-ADMIN-001` / `finvia_admin_access` | Alta | ✔ (1) |

**Cobertura:** 10/10 técnicas ejecutadas tienen detección. Totales por regla
verificados: R-IDOR-001=6, R-IDOR-002=1, R-SSRF-001=5, R-S3-001=1,
R-BRUTE-001=1, R-BRUTE-002=1, R-JWT-001=1, R-ADMIN-001=1  → **17 alertas**.

## Correlaciones de alto valor (reglas compuestas)
- **R-JWT-001 + R-ADMIN-001** en secuencia desde la misma IP = escalada de
  privilegios confirmada (token forjado usado contra el endpoint admin).
- **R-SSRF-001 (metadata) + R-S3-001** = pivote a nube con robo de credenciales
  y lectura de secretos → incidente crítico (activar IRP, ver
  `plan_respuesta_incidentes.md`).
- **R-BRUTE-001 → R-BRUTE-002** = toma de control de cuenta.

> Nota sobre falsos positivos: `R-IDOR-001` solo dispara ante accesos **servidos
> (200)** a recursos ajenos; el barrido secuencial (incluidos 404) lo captura
> `R-IDOR-002` por volumen. Así se reduce el ruido sin perder la señal del ataque.
