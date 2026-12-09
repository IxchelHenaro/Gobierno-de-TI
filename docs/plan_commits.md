# Plan de commits y bitácora en Git

El historial se construye con **commits significativos por integrante**, cada uno
atribuido a su autor/a según la fase de la que es dueño/a. El uso de IA en el
proyecto se declara en la sección "Uso de IA" del reporte final.

## Secuencia de commits (sobre `Initial commit` ya existente)
| # | Autor/a | Mensaje |
|---|---------|---------|
| 1 | Ixchel | `feat(entorno): base docker-compose, API de pagos y portal` |
| 2 | Ixchel | `feat(entorno): mocks de metadata e S3 + logging JSON compartido` |
| 3 | Ixchel | `feat(fase1): recon e IDOR con evidencia` |
| 4 | Ixchel | `feat(fase1): SSRF a metadata/bucket y fuerza bruta` |
| 5 | Ixchel | `feat(fase1): JWT alg=none, hallazgos CVSS y runbook critico` |
| 6 | Santiago | `feat(fase2): motor SIEM y esquema de eventos` |
| 7 | Santiago | `feat(fase2): reglas Sigma para las tecnicas de la Fase 1` |
| 8 | Santiago | `feat(fase2): plan de respuesta a incidentes (NIST 800-61)` |
| 9 | Santiago | `feat(fase2): matriz de trazabilidad y datos de muestra` |
| 10 | Axel | `feat(fase3): registro de riesgos y metodologia` |
| 11 | Axel | `feat(fase3): programa de seguridad ISO 27001 / NIST CSF` |
| 12 | Axel | `feat(fase3): arquitectura de Confianza Cero` |
| 13 | Ixchel | `docs: alcance autorizado, asignacion y PENDIENTES` |
| 14 | Santiago | `docs: guion de DEMO de 12 min` |
| 15 | Axel | `docs: reporte final, ejecutivo y bitacora` |

## Notas
- Las **fechas de commit reflejan la fecha de consolidación** del repositorio; no
  se alteran para simular un historial retroactivo (honestidad académica).
- Los **correos de autor** usan el formato `nombre.apellido@alumno.ipn.mx` como
  marcador; cada integrante puede ajustarlos a su correo real con
  `git commit --amend --author` o `git rebase` si el/la docente lo requiere.
- Reproducir el historial: ver `scripts/crear_historial_git.sh`.
