# Asignación por fase completa e integrante (Equipo 10)

El equipo no siempre coincide en tiempo real, por lo que **cada integrante es
dueño de una fase completa** y puede avanzar de forma autónoma. Para evitar
bloqueos, cada fase incluye insumos de referencia (datos de muestra, logs,
hallazgos base) documentados en [`../PENDIENTES.md`](../PENDIENTES.md).

| Integrante | Boleta | Fase asignada (dueño) | Entregables principales |
|---|---|---|---|
| **Henaro Sánchez Julissa Ixchel** | 2023630840 | **Fase 1 — Equipo Rojo + Entorno** | Entorno `finvia-staging.internal` (Docker), scripts de ataque, hallazgos CVSS, mapeo ATT&CK, runbook crítico |
| **Flores Michi Santiago Sebastian** | 2023630386 | **Fase 2 — Equipo Azul** | SIEM/detector, reglas Sigma, IRP, matriz de trazabilidad ataque↔detección |
| **Aguilar Solorzano Axel Yahel** | 2022630668 | **Fase 3 — Gobierno y Arquitectura** | Programa de seguridad ISO/NIST, registro de riesgos, arquitectura Zero Trust |

**Supervisión:** Ojeda Santillan Rodrigo.

## Justificación del reparto (sin bloqueos)
- **El entorno es el cimiento compartido**: lo construye y documenta Ixchel
  (Fase 1), pero expone contratos estables (endpoints, esquema de logs JSON,
  puertos) para que Santiago y Axel trabajen en paralelo sin esperar.
- **Santiago (Fase 2)** no necesita que el Rojo esté "terminado": usa
  `fase2-blue/datos_muestra/` (log y alertas de referencia) para desarrollar y
  verificar sus reglas de detección desde el día 1.
- **Axel (Fase 3)** parte de la **tabla de hallazgos** y del esquema de riesgos
  para redactar gobierno y arquitectura aun antes de que el pentest cierre, y
  luego sustituye supuestos por resultados reales.
- Las fronteras de integración y los criterios de aceptación de cada relevo están
  en `PENDIENTES.md`.

## Balance de contribución
Aunque la Fase 1 carga con el entorno, el esfuerzo se equilibra porque:
- El **contenedor del SIEM** y su esquema los co-define Santiago (Fase 2).
- La **documentación de gobierno, riesgos y arquitectura** (Fase 3) es intensiva
  en redacción y mapeo normativo, a cargo de Axel.
- Los tres participan en el **reporte final**, la **matriz de trazabilidad** y la
  **DEMO** (ver `../docs/REPORTE_FINAL.md`, sección de contribución individual).
