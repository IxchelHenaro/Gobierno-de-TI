# Bitácora del proyecto — Equipo 10 (Computer Security 6CV1)

Registro cronológico del trabajo, alineado a las fases y fechas del proyecto
integrador. Las fechas de hito corresponden a la planeación del grupo; la
consolidación técnica del repositorio se realizó en la recta final del semestre.

| Fecha | Fase / hito | Actividad | Responsable |
|---|---|---|---|
| 14 sep | Registro y propuesta | Registro del equipo, propuesta de 1 cuartilla, alcance autorizado y creación del repositorio con README/bitácora | Equipo 10 |
| 15–27 sep | Fase 1 | Diseño y despliegue del entorno `finvia-staging.internal` (API de pagos, portal, mocks de nube), logging JSON | Ixchel |
| 28–29 sep | Fase 1 | Reconocimiento, explotación (IDOR, SSRF, fuerza bruta) y post-explotación (JWT); hallazgos con CVSS y ATT&CK; runbook crítico. **Cierre 1er parcial** | Ixchel |
| oct | Fase 2 | Definición del esquema de eventos y del motor SIEM; reglas Sigma por técnica | Santiago |
| 1–3 nov | Fase 2 | Verificación de detección contra la Fase 1, IRP y matriz de trazabilidad. **Cierre 2o parcial** | Santiago |
| nov | Fase 3 | Registro de riesgos, impacto de negocio y plazos (apetito ≤90 d) | Axel |
| nov–dic | Fase 3 | Programa de seguridad ISO 27001:2022/NIST CSF y arquitectura Zero Trust | Axel |
| 8 dic | Fase 3 | DEMO final y consolidación. **Cierre 3er parcial** | Equipo 10 |
| 9 dic | Integración | Consolidación del repositorio, reporte final (técnico + ejecutivo), matriz y guion de DEMO | Equipo 10 |
| 10 dic | Exposición | Presentación de 12 min + reporte ejecutivo + preguntas individuales | Equipo 10 |

## Verificaciones realizadas
- Entorno levantado con `docker compose up --build -d`.
- Fase 1 ejecutada de extremo a extremo: 5 cadenas de ataque con evidencia en `fase1-red/evidencias/`.
- Fase 2 verificada: **17 alertas**, cobertura 10/10 técnicas (`detector.py --once`).
- CVSS v3.1 de los 6 hallazgos calculado (no estimado).
