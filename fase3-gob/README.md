# Fase 3 — Gobierno y Arquitectura

**Responsable:** Aguilar Solorzano Axel Yahel · **Equipo 10 · 6CV1 · ESCOM-IPN**

Cierra el ciclo: a partir de los hallazgos (Fase 1) y su detección (Fase 2),
define cómo **gobernar** el entorno y qué **arquitectura** lo hace defendible.

## Contenido
- [`programa_seguridad.md`](programa_seguridad.md) — SGSI, políticas basadas en
  **ISO/IEC 27001:2022 (Anexo A)** y mapeo a **NIST CSF**, con declaración de
  aplicabilidad y KPIs.
- [`registro_riesgos.md`](registro_riesgos.md) + [`registro_riesgos.csv`](registro_riesgos.csv)
  — gestión de riesgos con impacto de negocio y plazos según el apetito de riesgo
  (**≤ 90 días** para críticos/altos).
- [`arquitectura_zero_trust.md`](arquitectura_zero_trust.md) — arquitectura de
  referencia de **Confianza Cero** (NIST SP 800-207) con diagramas y hoja de ruta.

## Relación con las otras fases
Cada control y cada decisión de arquitectura **traza de vuelta** a un hallazgo de
la Fase 1 y a una regla de detección de la Fase 2, de modo que el gobierno no es
abstracto sino una respuesta directa a los riesgos demostrados.
