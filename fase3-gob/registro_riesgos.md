# Registro de riesgos — Finvia

**Responsable de la fase:** Aguilar Solorzano Axel Yahel · **Equipo 10 · 6CV1**
Datos fuente en [`registro_riesgos.csv`](registro_riesgos.csv) (apto para importar
en hoja de cálculo o GRC).

## Metodología
- **Identificación:** cada riesgo proviene de un hallazgo de la Fase 1 o de una
  brecha de gobierno transversal.
- **Valoración:** nivel = Probabilidad × Impacto, informado por el **CVSS v3.1**
  del hallazgo y por el **impacto de negocio/regulatorio** (CNBV, Banxico, Ley
  FinTech).
- **Apetito de riesgo (organizacional):** los riesgos **críticos y altos deben
  tratarse en ≤ 90 días**; los medios en ≤ 180 días. No se aceptan riesgos
  críticos residuales.
- **Tratamiento:** mitigar / transferir / evitar / aceptar (aquí todos *mitigar*).

### Matriz de calor (probabilidad × impacto)
| Prob. \ Impacto | Bajo | Medio | Alto |
|---|---|---|---|
| **Alta** | Medio | Alto | **Crítico** |
| **Media** | Bajo | Medio | **Alto** |
| **Baja** | Bajo | Bajo | Medio |

## Riesgos
| ID | Riesgo | Hallazgo | Nivel inherente | Control ISO 27001:2022 | NIST CSF | Plazo | Residual | Estado |
|----|--------|----------|:---:|---|---|:---:|:---:|:---:|
| R-01 | Toma de control de cuenta admin por fuerza bruta | FINV-003 | **Crítico** | A.8.5, A.5.17, A.8.24 | PR.AC-1/7, DE.CM-1 | ≤90 d | Bajo | Abierto |
| R-02 | Suplantación por JWT inseguro | FINV-004 | **Crítico** | A.8.24, A.8.5, A.8.26 | PR.AC-1, PR.DS-2 | ≤90 d | Bajo | Abierto |
| R-03 | Compromiso de nube por SSRF (IAM) | FINV-001 | Alto | A.8.26, A.8.22, A.8.9 | PR.DS, PR.AC-5 | ≤90 d | Bajo | Abierto |
| R-04 | Fuga de secretos por bucket público | FINV-006 | Alto | A.8.9, A.5.23, A.8.12 | PR.DS-1, PR.IP-1 | ≤90 d | Bajo | Abierto |
| R-05 | Acceso admin no autorizado | FINV-005 | Alto | A.5.15, A.8.3, A.8.2 | PR.AC-4/6 | ≤90 d | Bajo | Abierto |
| R-06 | Fuga masiva de datos de clientes (IDOR) | FINV-002 | Alto | A.8.3, A.5.15, A.8.26 | PR.AC-4, PR.DS-5 | ≤90 d | Medio | Abierto |
| R-07 | Incumplimiento regulatorio CNBV/Banxico | FINV-002/006 | Alto | A.5.31, A.5.34, A.5.36 | ID.GV-3 | ≤90 d | Medio | Abierto |
| R-08 | Detección tardía por falta de monitoreo | Transversal | Medio | A.8.15, A.8.16 | DE.CM-1, DE.AE-3 | ≤90 d | Bajo | En progreso |
| R-09 | Ausencia de MFA en cuentas privilegiadas | FINV-003/005 | Alto | A.8.5, A.8.2 | PR.AC-7 | ≤90 d | Bajo | Abierto |
| R-10 | Secretos/hashes débiles en el SDLC | FINV-004/006 | Medio | A.8.24, A.8.28, A.8.31 | PR.DS-2, PR.IP-2 | ≤180 d | Bajo | Abierto |

## Impacto de negocio (resumen para la dirección)
- **R-01, R-02** (críticos): un atacante toma control administrativo sin
  credenciales legítimas → fraude transaccional, manipulación de pagos y
  exposición total de datos. Prioridad máxima.
- **R-03, R-04** habilitan el salto a la infraestructura de nube (credenciales y
  secretos) → compromiso del entorno completo.
- **R-06, R-07**: la fuga de datos de clientes conlleva **riesgo regulatorio y
  reputacional** directo ante CNBV/Banxico.
- **R-08** (monitoreo) ya está **en progreso**: el SIEM de la Fase 2 detecta
  hoy el 100 % de las técnicas probadas, reduciendo el tiempo de detección.
