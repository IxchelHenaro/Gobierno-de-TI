# Programa de seguridad de la información — Finvia

**Responsable de la fase:** Aguilar Solorzano Axel Yahel · **Equipo 10 · 6CV1**
**Marcos:** ISO/IEC 27001:2022 (Anexo A) · NIST Cybersecurity Framework (CSF) ·
contexto regulatorio **CNBV / Banxico / Ley FinTech**.

## 1. Gobierno y alcance
El programa cubre el entorno de pagos de Finvia (API, portal, componentes de
nube de staging). La seguridad de la información se trata como **responsabilidad
de gobierno de TI**: la alta dirección define el **apetito de riesgo**
(críticos/altos a ≤ 90 días), aprueba las políticas y recibe el registro de
riesgos. El SGSI se rige por el ciclo **Planear-Hacer-Verificar-Actuar**.

### Alineación con las funciones del NIST CSF
| Función | Qué cubre en Finvia | Evidencia en el proyecto |
|---|---|---|
| **Identificar (ID)** | Inventario de activos, registro de riesgos, cumplimiento | `registro_riesgos.csv`, alcance autorizado |
| **Proteger (PR)** | Control de acceso, cripto, config segura, Zero Trust | Remediaciones de Fase 1, `arquitectura_zero_trust.md` |
| **Detectar (DE)** | Monitoreo SIEM y reglas de detección | Fase 2 (`siem_reglas.md`) |
| **Responder (RS)** | Plan de respuesta a incidentes | `plan_respuesta_incidentes.md` |
| **Recuperar (RC)** | Restauración, rotación de secretos, lecciones | Playbooks del IRP |

## 2. Políticas (basadas en el Anexo A de ISO/IEC 27001:2022)
El Anexo A 2022 agrupa 93 controles en 4 temas. Se enuncian las políticas clave
y su control, priorizando las que remedian los hallazgos.

### 2.1 Controles organizacionales (A.5)
- **Política de control de acceso (A.5.15):** acceso por mínimo privilegio y
  necesidad de conocer; autorización a nivel de objeto obligatoria *(remedia
  FINV-002, FINV-005)*.
- **Identidades y autenticación (A.5.16, A.5.17):** gestión del ciclo de vida de
  identidades y de la información de autenticación; prohibición de secretos
  embebidos *(FINV-004, FINV-006)*.
- **Seguridad en servicios de nube (A.5.23):** línea base de configuración segura
  del proveedor; buckets privados por defecto *(FINV-006)*.
- **Cumplimiento y requisitos legales (A.5.31, A.5.34, A.5.36):** mapa regulatorio
  CNBV/Banxico/Ley FinTech, privacidad de datos de clientes *(R-07)*.
- **Respuesta a incidentes (A.5.24–A.5.28):** procedimientos, roles y aprendizaje.

### 2.2 Controles de personas (A.6)
- Concienciación y formación en seguridad (A.6.3); acuerdos de confidencialidad
  (A.6.6); gestión de accesos al alta/baja (A.6.1, A.6.5).

### 2.3 Controles físicos (A.7)
- Para servicios en nube, la seguridad física se hereda del proveedor bajo el
  modelo de **responsabilidad compartida**; se documenta y verifica por
  certificaciones del proveedor (A.7.x aplicables).

### 2.4 Controles tecnológicos (A.8) — núcleo técnico
- **Autenticación segura (A.8.5):** MFA en cuentas privilegiadas, rate limiting
  y bloqueo progresivo *(FINV-003)*.
- **Gestión de accesos privilegiados (A.8.2):** segregación y revisión periódica.
- **Restricción de acceso a la información (A.8.3):** verificación de propiedad
  en cada petición *(FINV-002)*.
- **Uso de criptografía (A.8.24):** algoritmos y gestión de llaves robustos;
  JWT firmado con secreto fuerte o asimétrico; hash argon2id *(FINV-004)*.
- **Gestión de configuración (A.8.9):** líneas base endurecidas, sin secretos en
  archivos *(FINV-006)*.
- **Seguridad de redes y segregación (A.8.20–A.8.23):** egress controlado; la app
  no alcanza IMDS ni almacenamiento interno *(FINV-001)*.
- **Registro y monitoreo (A.8.15, A.8.16):** telemetría centralizada y detección
  *(Fase 2)*.
- **Seguridad en el desarrollo (A.8.25–A.8.28, A.8.31):** SDLC seguro, revisión de
  código, separación de entornos, principios de codificación segura.
- **Prevención de fuga de datos (A.8.12):** controles sobre datos de clientes.

## 3. Declaración de aplicabilidad (extracto)
| Control | ¿Aplica? | Estado | Hallazgo/Riesgo |
|---|:--:|---|---|
| A.8.5 Autenticación segura | Sí | A implementar (≤90 d) | FINV-003, R-01/R-09 |
| A.8.24 Criptografía | Sí | A implementar (≤90 d) | FINV-004, R-02 |
| A.8.26 Requisitos de seguridad de apps | Sí | A implementar (≤90 d) | FINV-001/002/005 |
| A.8.9 Gestión de configuración | Sí | A implementar (≤90 d) | FINV-006, R-04 |
| A.8.15/8.16 Registro y monitoreo | Sí | **Implementado (Fase 2)** | R-08 |
| A.5.15 Control de acceso | Sí | A implementar (≤90 d) | FINV-002/005, R-05/R-06 |
| A.5.23 Seguridad en nube | Sí | A implementar (≤90 d) | FINV-006 |

## 4. Métricas e indicadores (KPIs/KRIs)
- % de hallazgos críticos/altos remediados dentro del apetito (**meta 100 % ≤ 90 d**).
- Tiempo medio de detección (MTTD) y de respuesta (MTTR) de incidentes.
- Cobertura de detección: % de técnicas ATT&CK con regla (**hoy 100 % de las probadas**).
- % de cuentas privilegiadas con MFA.

## 5. Mejora continua
Revisión trimestral del SGSI, re-prueba (re-pentest) tras remediación, y
actualización del registro de riesgos y de las reglas del SIEM con cada
incidente o cambio arquitectónico.
