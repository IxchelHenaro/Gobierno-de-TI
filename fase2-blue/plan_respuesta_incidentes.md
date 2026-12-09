# Plan de Respuesta a Incidentes (IRP) — Finvia

**Alcance:** entorno de staging `finvia-staging.internal` y, como marco de
referencia, los servicios de pagos de Finvia. **Base metodológica:** NIST SP
800-61r2 e ISO/IEC 27035. **Responsable de la fase:** Flores Michi Santiago Sebastian.

## 1. Roles y responsabilidades
| Rol | Responsable (lab) | Función |
|---|---|---|
| Líder de incidente (IC) | Santiago (Equipo Azul) | Coordina, decide escalamiento |
| Analista SOC | Rotativo | Triage de alertas del SIEM |
| Equipo Rojo / Forense | Ixchel | Reproduce y acota el vector |
| Gobierno / Cumplimiento | Axel | Notificación regulatoria, registro de riesgos |
| Contacto de dirección | Prof. Ojeda Santillan Rodrigo (sup.) | Aprobación de acciones mayores |

## 2. Clasificación de severidad y SLA
| Nivel | Criterio | Tiempo de respuesta | Ejemplos (alertas) |
|---|---|---|---|
| **P1 Crítico** | Compromiso de credenciales/infra o de datos de clientes | Triage ≤ 15 min; contención ≤ 1 h | R-SSRF-001 (IAM), R-JWT-001, R-BRUTE-002 |
| **P2 Alto** | Acceso no autorizado confirmado | Triage ≤ 1 h; contención ≤ 4 h | R-IDOR-001/002, R-ADMIN-001, R-BRUTE-001 |
| **P3 Medio** | Exposición/recon sin impacto directo | Triage ≤ 8 h | R-S3-001, R-JWT-002 |

## 3. Ciclo de vida del incidente (NIST SP 800-61)

### 3.1 Preparación
- Telemetría JSON centralizada + SIEM con las reglas de `reglas_sigma/`.
- Este IRP, lista de contactos y criterios de notificación regulatoria
  (CNBV / Banxico conforme a la regulación FinTech) documentados.
- Respaldo de configuración y capacidad de rotar secretos/credenciales.

### 3.2 Detección y análisis
- El SOC recibe alertas del SIEM (`alertas.jsonl`).
- **Triage:** confirmar verdadero/falso positivo con el campo `evento_origen`.
- **Correlación:** aplicar las reglas compuestas de la matriz (p. ej.
  R-JWT-001 → R-ADMIN-001 = escalada confirmada).
- Registrar línea de tiempo con `src_ip`, `actor_sub` y marcas de tiempo.

### 3.3 Contención, erradicación y recuperación (playbooks)

**Playbook A — SSRF / robo de credenciales de nube (R-SSRF-001)**
1. Contener: bloquear egress de `app-pagos` hacia IMDS y bucket; aislar el servicio.
2. Erradicar: **rotar credenciales IAM** y todos los secretos del bucket;
   desplegar lista blanca de URLs y IMDSv2.
3. Recuperar: validar que el SSRF ya no alcanza destinos internos; reabrir egress mínimo.

**Playbook B — Abuso de JWT / escalada admin (R-JWT-001 + R-ADMIN-001)**
1. Contener: invalidar tokens emitidos; forzar recierre de sesión.
2. Erradicar: rechazar `alg=none`, rotar `JWT_SECRET` (o pasar a RS256), corregir autz admin.
3. Recuperar: revisar accesos admin recientes en busca de exfiltración.

**Playbook C — Fuerza bruta / toma de cuenta (R-BRUTE-001/002)**
1. Contener: bloquear IP origen; bloquear/forzar reset de la cuenta afectada.
2. Erradicar: activar rate limiting + MFA; migrar hashes a argon2id.
3. Recuperar: investigar actividad de la cuenta durante el periodo comprometido.

**Playbook D — IDOR / fuga de datos de clientes (R-IDOR-001/002)**
1. Contener: desactivar endpoint afectado o aplicar verificación de propiedad urgente.
2. Erradicar: control de acceso a nivel de objeto; identificadores opacos.
3. Recuperar: determinar alcance de datos expuestos para notificación.

### 3.4 Actividad posterior al incidente
- Informe de lecciones aprendidas en ≤ 5 días hábiles.
- Actualizar `../fase3-gob/registro_riesgos.csv` (estado/tratamiento) y reglas del SIEM.
- Evaluar **deber de notificación** a clientes y a la autoridad (CNBV/Banxico)
  según el tipo de datos afectados y los plazos regulatorios.

## 4. Criterios de escalamiento regulatorio
Cualquier incidente P1 que involucre datos personales/financieros de clientes o
credenciales de infraestructura se eleva a Gobierno/Cumplimiento para evaluar la
notificación obligatoria conforme a la Ley para Regular las Instituciones de
Tecnología Financiera y las disposiciones de CNBV/Banxico.
