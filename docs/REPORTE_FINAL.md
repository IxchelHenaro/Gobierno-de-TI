# Proyecto Integrador — Evaluación y Defensa de un Entorno
## Reporte final

**Instituto Politécnico Nacional · Escuela Superior de Cómputo**
**Ingeniería en Sistemas Computacionales · Gobierno de TI / Computer Security · Grupo 6CV1 · Semestre 27/1**

**Equipo 10**
- Henaro Sánchez Julissa Ixchel — 2023630840
- Flores Michi Santiago Sebastian — 2023630386
- Aguilar Solorzano Axel Yahel — 2022630668

**Supervisión:** Ojeda Santillan Rodrigo · **Fecha:** diciembre de 2026
**Organización evaluada (ficticia):** Finvia S.A. de C.V. — pagos electrónicos (México)
**Clasificación del documento:** Confidencial — uso académico

---

## 1. Resumen ejecutivo

Finvia S.A. de C.V. es una organización ficticia del sector de pagos electrónicos
sujeta, en la narrativa del proyecto, a la regulación de la CNBV, Banxico y la Ley
FinTech. Sobre su entorno de pruebas `finvia-staging.internal` —infraestructura
**autorizada, de laboratorio y de propiedad del equipo**— se ejecutó el ciclo
completo de seguridad exigido por el proyecto: **equipo rojo** (prueba de
penetración), **equipo azul** (detección y respuesta) y **gobierno** (programa de
seguridad y arquitectura de referencia).

La prueba, de tipo caja gris, identificó **seis vulnerabilidades**: dos
**críticas** (CVSS 9.1), tres **altas** y una media. Lo relevante para el negocio
no es solo su número, sino que se **encadenan**: partiendo de una cuenta de
cliente ordinaria, el equipo demostró en vivo cómo acceder a datos de otros
clientes (IDOR), usar la propia API como trampolín hacia la nube para **robar
credenciales IAM y secretos** (SSRF), y finalmente **tomar el control de la cuenta
de administrador** (fuerza bruta sin límites y forja de tokens JWT), exportando la
base completa de usuarios y cuentas.

Frente a ello, el equipo azul construyó un **SIEM** con reglas de detección que,
verificadas contra los ataques reales, generan **17 alertas** y cubren el **100 %
(10/10) de las técnicas** ejecutadas, acompañadas de un plan de respuesta a
incidentes. La fase de gobierno trasladó cada hallazgo a un **registro de
riesgos** con controles de ISO/IEC 27001:2022 y NIST CSF, plazos acordes al
apetito de riesgo (**≤ 90 días** para críticos y altos) y una **arquitectura de
Confianza Cero** que elimina de raíz las causas observadas.

Conclusión: el entorno es defendible. Las fallas son conocidas, priorizadas y
corregibles con cambios de configuración y de controles de autenticación y
acceso, sin inversión mayor.

---

## 2. Entorno y alcance autorizado

### 2.1 Regla de ética
El ejercicio se realizó **exclusivamente** sobre `finvia-staging.internal`,
entorno ficticio simulado de forma local y contenedorizada, propiedad del equipo.
Todo dato, credencial, CLABE y saldo es inventado y vive únicamente dentro de los
contenedores. No se tocaron sistemas de terceros ni de producción. Rige la
**regla de oro**: *si no puede explicarse y reproducirse en vivo dentro del
entorno autorizado, no se entrega.*

### 2.2 Componentes del entorno
| Componente | Rol | Debilidades plantadas |
|---|---|---|
| **app-pagos** (Flask) | API de pagos + portal de clientes (pruebas) | SSRF, IDOR, sin rate-limit, JWT inseguro, autz admin |
| **mock-metadata** | Servicio de metadatos de instancia (IMDS) estilo nube | Expone credenciales IAM a quien lo alcance |
| **mock-s3** | Bucket de objetos `finvia-staging-assets` | Listado/lectura anónima; secretos en archivos |
| **siem** | Motor de detección (Equipo Azul) | — (control defensivo) |

Arquitectura (resumen): el cliente interactúa con la API; la API, mal segmentada,
puede alcanzar el servicio de metadatos y el bucket interno; todos los servicios
emiten telemetría JSON a un volumen compartido que consume el SIEM.

### 2.3 Alcance
- **Dentro:** autenticación, control de acceso, validación de entradas,
  configuración de nube y dependencias; caja gris con usuario registrado; 5 días.
- **Fuera:** producción, datos reales, DoS/DDoS, ingeniería social, terceros
  (proveedor de nube real, procesador de tarjetas).
- **Marcos:** PTES, OWASP WSTG v4.2, CVSS v3.1, MITRE ATT&CK, ISO/IEC 27001:2022,
  NIST CSF.

### 2.4 Reproducibilidad
```bash
cd entorno && docker compose up --build -d            # levantar
docker compose --profile rojo run --rm atacante ./run_all.sh   # Fase 1
docker compose run --rm siem python detector.py --once          # Fase 2
```

---

## 3. Metodología

Se siguió **PTES** como marco de proceso (reconocimiento → análisis de
vulnerabilidades → explotación → post-explotación → reporte) y la **OWASP Testing
Guide v4.2** como catálogo de pruebas de aplicación web. Cada hallazgo se
**puntuó con CVSS v3.1** (cálculo, no estimación) y se **mapeó a MITRE ATT&CK**
para describir la táctica y técnica del adversario. La fase defensiva tradujo cada
técnica en reglas de detección verificables; la fase de gobierno ancló cada riesgo
a controles de ISO/IEC 27001:2022 (Anexo A) y a las funciones del NIST CSF.

---

## 4. Fase 1 — Equipo Rojo (pentest y ATT&CK)

### 4.1 Reconocimiento
Se mapeó la superficie de la API (`00_recon.py`): endpoints de autenticación,
consulta de usuarios y cuentas, prueba de webhooks y export administrativo. Se
identificaron tres candidatos inmediatos: endpoints que exigen token pero no
verifican propiedad (IDOR), una función que realiza peticiones del lado del
servidor (SSRF) y un login sin señales de bloqueo (fuerza bruta).

### 4.2 Hallazgos
Resumen (detalle completo en `fase1-red/hallazgos/`):

| ID | Hallazgo | CVSS | Sev. | OWASP | ATT&CK |
|----|----------|:---:|:---:|-------|--------|
| FINV-004 | JWT con secreto débil y `alg=none` | 9.1 | Crítica | A02/A07 | T1550, T1078 |
| FINV-003 | Login sin límite de intentos | 9.1 | Crítica | A07 | T1110.001 |
| FINV-001 | SSRF en prueba de webhooks → metadata/bucket | 8.5 | Alta | A10 | T1552.005, T1530 |
| FINV-006 | Bucket `finvia-staging-assets` público con secretos | 7.5 | Alta | A05 | T1530 |
| FINV-005 | Autorización rota en endpoint admin | 7.1 | Alta | A01 | T1078 |
| FINV-002 | IDOR en usuarios y cuentas | 6.5 | Media | A01 | T1190, T1087 |

Observaciones por hallazgo:
- **FINV-001 (SSRF):** la función "probar webhook" consulta cualquier URL del
  lado del servidor sin lista blanca, permitiendo alcanzar el IMDS (robo de
  credenciales IAM temporales) y el bucket interno (lectura de `config/app.env`
  con `JWT_SECRET=finvia`). Impacto de negocio crítico pese a su CVSS 8.5.
- **FINV-002 (IDOR):** identificadores secuenciales y ausencia de verificación de
  propiedad exponen datos personales y financieros de todos los clientes;
  clasificada Media por CVSS (solo confidencialidad) pero de alto impacto
  regulatorio.
- **FINV-003 (sin rate-limit):** sin bloqueo ni MFA y con hash SHA-1 sin sal; la
  contraseña del administrador se obtuvo en 8 intentos y 0.02 s.
- **FINV-004 (JWT):** el verificador acepta `alg=none`, permitiendo forjar
  tokens con rol arbitrario sin conocer el secreto; además el secreto es débil y
  quedó expuesto en el bucket.
- **FINV-005 (autz admin):** el endpoint administrativo confía únicamente en el
  claim `rol` del token, por lo que un token forjado basta para exfiltrar datos.
- **FINV-006 (bucket público):** listado y descarga anónimos, con secretos en
  texto claro.

### 4.3 Cadena de ataque (post-explotación)
`Cliente (Ana)` → **IDOR** (enumera clientes y descubre la cuenta admin) →
**SSRF** (roba credenciales IAM y lee el secreto `JWT_SECRET`) →
**fuerza bruta / JWT forjado** (rol admin) → **`GET /api/admin/export`**
(usuarios con `api_key`, cuentas con CLABE y saldos). Esta cadena demuestra el
salto de privilegio mínimo a compromiso total del entorno.

### 4.4 Vulnerabilidad crítica reproducible (runbook)
El documento `fase1-red/runbook_critico.md` detalla paso a paso, con comandos y
evidencia real capturada, la cadena **SSRF → credenciales IAM → secretos del
bucket**, elegida por su impacto de negocio crítico y su valor demostrativo en la
exposición en vivo. La evidencia JSON de cada ataque se guarda en
`fase1-red/evidencias/`.

---

## 5. Fase 2 — Equipo Azul (detección y respuesta)

### 5.1 Arquitectura de monitoreo
Todos los servicios emiten **telemetría estructurada** (un evento JSON por línea)
a un volumen compartido (`/var/log/finvia/app.jsonl`). El motor SIEM
(`entorno/siem/detector.py`) ingiere ese flujo y evalúa las reglas de detección,
emitiendo alertas a `alertas.jsonl`. Es un SIEM ligero (solo biblioteca estándar)
para poder explicarlo y reproducirlo en vivo; las reglas se entregan además en
formato **Sigma** (`fase2-blue/reglas_sigma/`), portable a Wazuh/Elastic/Splunk.

### 5.2 Reglas de detección
Nueve reglas cubren las técnicas de la Fase 1 (SSRF/robo IAM, IDOR acceso y
enumeración, fuerza bruta y compromiso, JWT alg=none y firma inválida, acceso
admin, listado anónimo de bucket). Cada regla declara su técnica ATT&CK, su nivel
y sus campos. El detalle está en `fase2-blue/siem_reglas.md`.

### 5.3 Verificación (evidencia de detección)
Tras ejecutar la Fase 1 y correr el SIEM en lote se obtuvieron **17 alertas**:

| Regla | Alertas | Técnica | Severidad |
|---|:--:|---|---|
| R-IDOR-001 | 6 | T1190 | Alta |
| R-IDOR-002 | 1 | T1087 | Alta |
| R-SSRF-001 | 5 | T1552.005/T1530 | Alta/Crítica |
| R-S3-001 | 1 | T1530 | Media |
| R-BRUTE-001 | 1 | T1110.001 | Alta |
| R-BRUTE-002 | 1 | T1110.004 | Crítica |
| R-JWT-001 | 1 | T1550 | Crítica |
| R-ADMIN-001 | 1 | T1078 | Alta |

Cobertura: **10/10 técnicas** ejecutadas tienen detección. Se afinó `R-IDOR-001`
para disparar solo ante accesos servidos (200) y delegar el barrido (incluidos
404) a `R-IDOR-002`, reduciendo falsos positivos sin perder la señal.

### 5.4 Plan de respuesta a incidentes
Basado en NIST SP 800-61, define roles, niveles de severidad con SLA (P1 crítico:
triage ≤ 15 min, contención ≤ 1 h) y **playbooks** por tipo de incidente (SSRF/robo
de credenciales, abuso de JWT/escalada, fuerza bruta/toma de cuenta, IDOR/fuga de
datos), además de criterios de **escalamiento regulatorio** a CNBV/Banxico.
Detalle en `fase2-blue/plan_respuesta_incidentes.md`.

---

## 6. Fase 3 — Gobierno y arquitectura de Confianza Cero

### 6.1 Programa de seguridad
El SGSI se estructura sobre el **Anexo A de ISO/IEC 27001:2022** (controles
organizacionales, de personas, físicos y tecnológicos) y las funciones del **NIST
CSF** (Identificar, Proteger, Detectar, Responder, Recuperar). Cada política clave
se vincula al hallazgo que remedia; por ejemplo, A.8.5 (autenticación segura) y
A.8.24 (criptografía) atienden FINV-003/004; A.8.3/A.5.15 (control de acceso)
atienden FINV-002/005; A.8.9/A.5.23 (configuración y nube) atienden FINV-006;
A.8.15/16 (registro y monitoreo) materializan la Fase 2. Incluye declaración de
aplicabilidad y KPIs (p. ej., % de críticos/altos remediados dentro del apetito).
Detalle en `fase3-gob/programa_seguridad.md`.

### 6.2 Gestión de riesgos
El registro (`fase3-gob/registro_riesgos.csv`) lista 10 riesgos, cada uno con
probabilidad, impacto, nivel inherente, control ISO/NIST, tratamiento,
responsable, **plazo (≤ 90 días para críticos/altos)** y riesgo residual. Los dos
riesgos críticos (toma de cuenta admin y suplantación por JWT) encabezan la
remediación.

### 6.3 Arquitectura de Confianza Cero
Siguiendo NIST SP 800-207 ("nunca confiar, siempre verificar"), se propone: IdP
con MFA y tokens de vida corta; API Gateway como punto de aplicación de políticas
(PEP) con mTLS y verificación de JWT asimétrico (fin de `alg=none`); un PDP para
autorización dinámica resuelta en servidor (fin de la confianza en el claim
`rol`); **microsegmentación y control de egress** para que la app no alcance el
IMDS ni el bucket (fin del SSRF útil); gestor de secretos; y el SIEM como plano de
monitoreo continuo. La hoja de ruta de adopción se alinea al apetito de riesgo
(0–30, 30–60, 60–90 días). Diagramas en `fase3-gob/arquitectura_zero_trust.md`.

---

## 7. Matriz de trazabilidad ataque ↔ detección

La coherencia rojo↔azul se resume así (detalle verificado en
`fase2-blue/matriz_ataque_deteccion.md`):

| Ataque (Fase 1) | Hallazgo | ATT&CK | Regla/Sigma (Fase 2) | Detectado |
|---|---|---|---|:--:|
| IDOR acceso ajeno | FINV-002 | T1190 | R-IDOR-001 / finvia_idor_acceso_ajeno | ✔ |
| IDOR enumeración | FINV-002 | T1087 | R-IDOR-002 / finvia_idor_enumeracion | ✔ |
| SSRF a interno/IMDS | FINV-001 | T1552.005 | R-SSRF-001 / finvia_ssrf_metadata | ✔ |
| Robo credenciales IAM | FINV-001 | T1552.005 | R-SSRF-001 | ✔ |
| Listado de bucket | FINV-006 | T1530 | R-S3-001 / finvia_s3_enum | ✔ |
| Fuerza bruta login | FINV-003 | T1110.001 | R-BRUTE-001 / finvia_auth_bruteforce | ✔ |
| Compromiso tras ráfaga | FINV-003 | T1110.004 | R-BRUTE-002 | ✔ |
| JWT alg=none | FINV-004 | T1550 | R-JWT-001 / finvia_jwt_tampering | ✔ |
| Escalada a export admin | FINV-005 | T1078 | R-ADMIN-001 / finvia_admin_access | ✔ |

**Cobertura total de las técnicas ejecutadas.** Las correlaciones compuestas
(JWT→admin; SSRF→S3; ráfaga→login exitoso) identifican incidentes de alta
confianza.

---

## 8. Riesgos y recomendaciones

### 8.1 Recomendaciones priorizadas (para la dirección)
1. **Autenticación robusta (≤ 90 d):** rate limiting + bloqueo progresivo, **MFA**
   obligatoria en cuentas privilegiadas, hash argon2id. *(R-01, R-09)*
2. **Tokens seguros (≤ 90 d):** rechazar `alg=none`, migrar a firma asimétrica o
   secreto fuerte en gestor de secretos, expiración corta. *(R-02)*
3. **Contención del SSRF y secretos (≤ 90 d):** lista blanca de URLs, IMDSv2,
   segmentación de egress, bucket privado, gestor de secretos. *(R-03, R-04)*
4. **Control de acceso por objeto (≤ 90 d):** verificación de propiedad en cada
   petición, identificadores opacos, no exponer `api_key`. *(R-05, R-06)*
5. **Operación del monitoreo:** mantener y afinar el SIEM; ensayar el IRP. *(R-08)*

### 8.2 Hoja de ruta
- **0–30 días:** quick wins (rechazar alg=none, rotar secretos, rate-limit,
  verificación de propiedad).
- **30–60 días:** gestor de secretos, bucket privado, IMDSv2, egress controlado.
- **60–90 días:** API Gateway/PEP, MFA privilegiadas, PDP con políticas.
- **Continuo:** afinamiento del SIEM, re-pentest, revisión trimestral del SGSI.

---

## 9. Conclusiones

El proyecto recorrió el ciclo completo de seguridad sobre un mismo entorno y
demostró, de extremo a extremo y **reproducible en vivo**, cómo un conjunto de
debilidades comunes en una fintech se encadena hasta comprometer el entorno, cómo
detectarlas con un SIEM y reglas trazables a ATT&CK, y cómo gobernarlas con
controles normativos y una arquitectura de Confianza Cero. Los hallazgos son
corregibles dentro del apetito de riesgo de la organización. El valor del trabajo
no está solo en encontrar fallas, sino en **cerrar el lazo**: cada ataque tiene su
detección, y cada riesgo su control con responsable y plazo.

---

## 10. Uso de IA

En línea con la política de transparencia del curso, declaramos el uso de un
asistente de IA (Claude, de Anthropic) durante el proyecto, así como el alcance y
los límites de ese uso:

**En qué asistió la IA**
- Andamiaje del entorno de laboratorio (estructura del `docker-compose`, código
  base de la API de pagos y de los servicios simulados), a partir de nuestras
  decisiones de diseño (qué vulnerabilidades plantar y cómo).
- Borradores de los scripts de ataque, de las reglas de detección (Sigma y motor
  SIEM) y de la documentación (hallazgos, IRP, programa de seguridad, arquitectura).
- Redacción y organización de este reporte y del ejecutivo.
- Cálculo asistido de los vectores CVSS v3.1.

**Qué hizo y verificó el equipo**
- Definimos el alcance, la narrativa de Finvia, las vulnerabilidades objetivo y el
  reparto por fases.
- **Ejecutamos y verificamos en vivo** todo el entorno: levantamos el stack,
  corrimos los cinco ataques de la Fase 1 y confirmamos que el SIEM de la Fase 2
  genera las 17 alertas y cubre las 10 técnicas. Los resultados de este reporte
  provienen de esas ejecuciones reales, no de supuestos.
- Revisamos y validamos cada hallazgo, puntaje CVSS, regla y recomendación;
  comprendemos y podemos explicar cada componente (regla de oro del curso).

**Límites y responsabilidad**
- El contenido fue revisado críticamente por el equipo; somos responsables del
  trabajo final, de su exactitud y de su defensa en la exposición.
- La IA no tuvo acceso a sistemas reales de terceros ni a datos reales; todo el
  ejercicio ocurrió en el entorno ficticio autorizado.
- Esta sección constituye la declaración de uso de IA del equipo, conforme lo
  solicita la rúbrica del curso.

---

## 11. Tabla de contribución individual

| Integrante | Fase (dueño/a) | Contribuciones principales | % aprox. |
|---|---|---|:--:|
| **Henaro Sánchez Julissa Ixchel** | Fase 1 + Entorno | Diseño y despliegue del entorno `finvia-staging.internal`; scripts de ataque (recon, IDOR, SSRF, fuerza bruta, JWT); hallazgos con CVSS y ATT&CK; runbook crítico; README y alcance | 34 % |
| **Flores Michi Santiago Sebastian** | Fase 2 | Motor SIEM y esquema de eventos; reglas Sigma; plan de respuesta a incidentes; matriz de trazabilidad; datos de muestra; guion de DEMO | 33 % |
| **Aguilar Solorzano Axel Yahel** | Fase 3 | Registro de riesgos y metodología; programa de seguridad ISO 27001:2022/NIST CSF; arquitectura de Confianza Cero; reporte final y ejecutivo | 33 % |

*Nota:* el entorno es el cimiento compartido; su propiedad recae en la Fase 1,
pero el esquema de eventos (con Fase 2) y el mapeo normativo (Fase 3) equilibran
el esfuerzo. Los tres integrantes participaron en el reporte, la matriz de
trazabilidad y la DEMO. El historial de Git refleja la autoría por fase.

---

## 12. Referencias

- OWASP. *Web Security Testing Guide v4.2* y *OWASP Top 10:2021*.
- PTES. *Penetration Testing Execution Standard*.
- FIRST. *Common Vulnerability Scoring System v3.1: Specification*.
- MITRE. *ATT&CK Enterprise Matrix* (T1190, T1087, T1110, T1552.005, T1530, T1550, T1078).
- ISO/IEC. *27001:2022 — Sistemas de gestión de seguridad de la información (Anexo A)*.
- NIST. *Cybersecurity Framework (CSF)*; *SP 800-61r2 (respuesta a incidentes)*;
  *SP 800-207 (Zero Trust Architecture)*.
- CNBV / Banxico. *Ley para Regular las Instituciones de Tecnología Financiera (Ley FinTech)*.
