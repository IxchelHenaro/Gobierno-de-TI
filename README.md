# Proyecto Integrador — Evaluación y Defensa de un Entorno
## Finvia S.A. de C.V. (entorno de laboratorio autorizado) · Equipo 10 · 6CV1 · ESCOM-IPN

Recorrido completo del ciclo de seguridad sobre un mismo entorno autorizado:
**atacar (rojo) → detectar y responder (azul) → gobernar (programa y arquitectura)**.

> **Entorno:** `finvia-staging.internal` — organización **ficticia** de pagos,
> simulada de forma local y contenedorizada. Lee primero
> [`docs/00_alcance_autorizado.md`](docs/00_alcance_autorizado.md) y la **regla de ética**.

**Integrantes:** Henaro Sánchez Julissa Ixchel · Flores Michi Santiago Sebastian ·
Aguilar Solorzano Axel Yahel · **Supervisión:** Ojeda Santillan Rodrigo.

---

## Inicio rápido (reproducible en vivo)
Requisitos: Docker Desktop (o Docker Engine + Compose v2).

```bash
# 1) Levantar el entorno
cd entorno
docker compose up --build -d

# 2) Fase 1 — Equipo Rojo (ejecuta todos los ataques)
docker compose --profile rojo run --rm atacante ./run_all.sh

# 3) Fase 2 — Equipo Azul (detección)
docker compose logs -f siem                        # en vivo
docker compose run --rm siem python detector.py --once   # en lote

# 4) Apagar y limpiar
docker compose down -v
```
Atajos equivalentes en [`scripts/`](scripts/) (`levantar.sh`, `correr_fase1.sh`,
`correr_fase2.sh`, `limpiar.sh`).

El portal de clientes queda en **http://localhost:8080** (login de demo precargado).

---

## Estructura del repositorio
```
.
├── README.md                     · esta guía
├── PENDIENTES.md                 · avance autónomo y relevos sin bloqueos
├── docs/                         · alcance, asignación, reportes, DEMO, bitácora
│   ├── 00_alcance_autorizado.md
│   ├── asignacion_equipo.md
│   ├── REPORTE_FINAL.md          · reporte final (12–18 cuartillas)
│   ├── REPORTE_EJECUTIVO.md      · para la dirección
│   ├── guion_demo_12min.md
│   ├── plan_commits.md · bitacora.md
├── entorno/                      · laboratorio finvia-staging.internal
│   ├── docker-compose.yml
│   ├── app-pagos/ · mock-metadata/ · mock-s3/ · siem/
├── fase1-red/                    · Equipo Rojo (pentest)
│   ├── ataques/ · hallazgos/ · evidencias/ · runbook_critico.md
├── fase2-blue/                   · Equipo Azul (detección y respuesta)
│   ├── reglas_sigma/ · siem_reglas.md · plan_respuesta_incidentes.md
│   ├── matriz_ataque_deteccion.md · datos_muestra/
└── fase3-gob/                    · Gobierno y arquitectura
    ├── programa_seguridad.md · registro_riesgos.{csv,md} · arquitectura_zero_trust.md
```

## Las tres fases
| Fase | Dueño/a | Entregable | Carpeta |
|---|---|---|---|
| 1 · Equipo Rojo | Ixchel | Pentest, CVSS, ATT&CK, runbook | [`fase1-red/`](fase1-red/) |
| 2 · Equipo Azul | Santiago | SIEM, Sigma, IRP, trazabilidad | [`fase2-blue/`](fase2-blue/) |
| 3 · Gobierno | Axel | ISO/NIST, riesgos, Zero Trust | [`fase3-gob/`](fase3-gob/) |

## Resultados verificados
- Fase 1: 6 hallazgos (2 críticos, 3 altos, 1 medio) con **CVSS v3.1 calculado**.
- Fase 2: **17 alertas**, cobertura **10/10** técnicas (matriz de trazabilidad).
- Fase 3: 10 riesgos tratados dentro del apetito (**≤90 d** críticos/altos).

> **Regla de oro:** si no puedes explicarlo y reproducirlo en vivo dentro del
> entorno autorizado, no se entrega. Todo aquí cumple ese criterio.
