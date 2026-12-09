# PENDIENTES.md — avance autónomo y relevos sin bloqueos

Documento vivo para que cada integrante avance en su fase sin esperar a los
demás. Cada sección registra: **(1)** lo completado y validado, **(2)** insumos,
supuestos base, puertos, endpoints, credenciales de prueba y datos disponibles, y
**(3)** tareas pendientes, puntos de integración y criterios de aceptación.

## Contratos estables del entorno (compartidos por todas las fases)
- **Portal/API:** `http://localhost:8080` (dentro de la red Docker: `http://app-pagos:8080`)
- **Metadata (IMDS simulado):** `http://metadata.finvia.internal` (alias de red)
- **Bucket S3 simulado:** `http://mock-s3:9000/finvia-staging-assets`
- **Log de eventos (JSON Lines):** `/var/log/finvia/app.jsonl` (volumen `finvia-logs`)
- **Alertas del SIEM:** `/var/log/finvia/alertas.jsonl`
- **Credenciales de prueba (ficticias):**
  - Cliente: `ana.torres@cliente.finvia.mx` / `Primavera2024`
  - Admin: `soporte@finvia.mx` / `Finvia123`
  - `JWT_SECRET=finvia` (débil, intencional)

---

## Fase 1 — Equipo Rojo (dueña: Ixchel)
**(1) Completado y validado**
- Entorno reproducible (`entorno/`) con 4 servicios + perfil `rojo`.
- 5 scripts de ataque con evidencia regenerable (`fase1-red/evidencias/`).
- 6 hallazgos con CVSS v3.1 y mapeo ATT&CK; runbook crítico SSRF reproducido.

**(2) Insumos / supuestos base**
- Esquema de eventos documentado en `fase2-blue/siem_reglas.md` (contrato con Fase 2).
- Los identificadores de usuario/cuenta son secuenciales (habilita IDOR).

**(3) Pendientes / integración / aceptación**
- [ ] (Opcional) añadir un hallazgo de dependencia vulnerable para profundidad extra.
- **Punto de integración:** mantener los nombres de campo del log si se agregan ataques.
- **Criterio de aceptación:** `run_all.sh` corre sin error y deja evidencia en `evidencias/`.

---

## Fase 2 — Equipo Azul (dueño: Santiago)
**(1) Completado y validado**
- Motor SIEM (`entorno/siem/detector.py`) con 9 reglas; verificado: 17 alertas, 10/10 técnicas.
- Reglas Sigma (`fase2-blue/reglas_sigma/`), IRP y matriz de trazabilidad.
- Datos de muestra (`fase2-blue/datos_muestra/`) para trabajar sin la Fase 1 corriendo.

**(2) Insumos / supuestos base**
- `datos_muestra/app_muestra.jsonl` (30 eventos) y `alertas_esperadas.jsonl` (16 alertas).
- Umbrales por entorno: `BRUTE_UMBRAL=5`, `BRUTE_VENTANA_S=60`, `IDOR_UMBRAL=5`.

**(3) Pendientes / integración / aceptación**
- [ ] (Opcional) exportar las reglas Sigma a Wazuh/Elastic con `sigma-cli` para un SIEM "real".
- **Punto de integración:** si la Fase 1 agrega eventos, añadir su regla y actualizar la matriz.
- **Criterio de aceptación:** `detector.py --once` detecta cada técnica de la Fase 1.

---

## Fase 3 — Gobierno y Arquitectura (dueño: Axel)
**(1) Completado y validado**
- Registro de riesgos (`fase3-gob/registro_riesgos.csv/.md`) con 10 riesgos trazados a hallazgos.
- Programa de seguridad ISO 27001:2022/NIST CSF y arquitectura Zero Trust con diagramas.

**(2) Insumos / supuestos base**
- Apetito de riesgo: ≤90 d críticos/altos, ≤180 d medios. Narrativa regulatoria CNBV/Banxico/Ley FinTech.
- Cada control se ancla a un hallazgo y a una regla de detección.

**(3) Pendientes / integración / aceptación**
- [ ] (Opcional) ampliar la Declaración de Aplicabilidad a los 93 controles del Anexo A.
- **Punto de integración:** sincronizar el estado de cada riesgo con la remediación real.
- **Criterio de aceptación:** cada hallazgo crítico/alto tiene control, responsable y plazo ≤90 d.

---

## Integración final (los 3)
- [ ] Revisar `docs/REPORTE_FINAL.md` y `REPORTE_EJECUTIVO.md`.
- [ ] Ensayar la DEMO con `docs/guion_demo_12min.md`.
- [ ] Verificar el historial de commits por integrante (`scripts/crear_historial_git.sh`).
