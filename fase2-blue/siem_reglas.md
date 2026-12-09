# SIEM y reglas de detección — Fase 2 (Equipo Azul)

**Responsable:** Flores Michi Santiago Sebastian · **Equipo 10 · 6CV1**

## Arquitectura de monitoreo
```
app-pagos / mock-metadata / mock-s3  --(JSON Lines)-->  /var/log/finvia/app.jsonl
                                                               |
                                                     [ SIEM: entorno/siem/detector.py ]
                                                               |
                                                   alertas -> /var/log/finvia/alertas.jsonl
```
Todas las apps emiten **telemetría estructurada** (un evento JSON por línea) a un
volumen compartido. El motor de detección ingiere ese flujo y evalúa las reglas
del Equipo Azul. Es un SIEM deliberadamente ligero (solo stdlib de Python) para
poder **explicarlo y reproducirlo en vivo** (regla de oro de la rúbrica).

### Esquema de eventos (campos clave)
| Evento | Campos relevantes | Generado por |
|---|---|---|
| `http_access` | method, path, status, src_ip | app-pagos (toda petición) |
| `auth_login` | email, resultado (exito/fallo), src_ip | login |
| `acceso_recurso` | recurso, recurso_id, owner_match, status, actor_sub | IDOR endpoints |
| `webhook_test` | target_url, target_host, ssrf_interno, actor_sub | webhook |
| `metadata_access` | recurso, path, src_ip | mock-metadata |
| `s3_access` | bucket, operacion, autenticado | mock-s3 |
| `jwt_anomalia` | anomalia, resultado, path | verificación JWT |
| `acceso_admin` | rol_presentado, autorizado, actor_sub | endpoint admin |

## Reglas implementadas
Las reglas viven en dos formas equivalentes:
1. **`reglas_sigma/*.yml`** — formato **Sigma** (estándar de la industria),
   portable a Wazuh, Elastic/Elastalert, Splunk, Chronicle, etc.
2. **`entorno/siem/detector.py`** — el motor que ejecuta la misma lógica en vivo.

| Regla SIEM | Sigma | Descripción | Nivel | Técnica |
|---|---|---|---|---|
| R-SSRF-001 | finvia_ssrf_metadata | SSRF a interno/IMDS y robo de credenciales IAM | high/critical | T1552.005, T1530 |
| R-IDOR-001 | finvia_idor_acceso_ajeno | Acceso servido (200) a recurso ajeno | high | T1190 |
| R-IDOR-002 | finvia_idor_enumeracion | Barrido de ≥5 recursos ajenos por actor | high | T1087 |
| R-BRUTE-001 | finvia_auth_bruteforce | ≥5 fallos de login por IP en 60 s | high | T1110.001 |
| R-BRUTE-002 | finvia_auth_bruteforce | Login exitoso tras ráfaga de fallos | critical | T1110.004 |
| R-JWT-001 | finvia_jwt_tampering | JWT alg=none aceptado (bypass de firma) | critical | T1550 |
| R-JWT-002 | finvia_jwt_tampering | Intento de manipulación (firma inválida) | medium | T1550 |
| R-ADMIN-001 | finvia_admin_access | Acceso a export administrativo | high | T1078 |
| R-S3-001 | finvia_s3_enum | Listado anónimo del bucket | medium | T1530 |

## Verificación (evidencia de que detecta los ataques de la Fase 1)
```bash
cd entorno
docker compose up --build -d
docker compose --profile rojo run --rm atacante ./run_all.sh   # Fase 1
docker compose run --rm siem python detector.py --once          # Fase 2 (lote)
```
Resultado verificado: **17 alertas**, cobertura 10/10 técnicas (ver
`matriz_ataque_deteccion.md`). Datos de muestra reproducibles en
`datos_muestra/` (`app_muestra.jsonl` y `alertas_esperadas.jsonl`).

## Despliegue en un SIEM "de producción" (opcional)
Las reglas Sigma se convierten al backend deseado con `sigma-cli`, por ejemplo:
```bash
pip install sigma-cli pysigma-backend-elasticsearch
sigma convert -t lucene fase2-blue/reglas_sigma/   # -> consultas para Elastic/Kibana
```
Para Wazuh se mapean los campos JSON a un decoder local y las reglas a
`local_rules.xml`; el `detector.py` sirve como especificación de referencia de
la lógica y los umbrales.

## Afinamiento y falsos positivos
- Umbrales configurables por variables de entorno (`BRUTE_UMBRAL`,
  `BRUTE_VENTANA_S`, `IDOR_UMBRAL`).
- Durante el ejercicio autorizado, las alertas generadas por el Equipo Rojo son
  esperadas; en operación se excluirían las IP/ventanas de pruebas aprobadas.
