# Fase 2 — Equipo Azul (Detección y Respuesta)

**Responsable:** Flores Michi Santiago Sebastian · **Equipo 10 · 6CV1 · ESCOM-IPN**

## Contenido
- [`siem_reglas.md`](siem_reglas.md) — arquitectura de monitoreo, esquema de
  eventos y catálogo de reglas de detección.
- [`reglas_sigma/`](reglas_sigma/) — reglas en formato **Sigma** (portables a
  Wazuh/Elastic/Splunk), una por cada técnica de la Fase 1.
- [`plan_respuesta_incidentes.md`](plan_respuesta_incidentes.md) — IRP basado en
  NIST SP 800-61 con roles, SLA y playbooks.
- [`matriz_ataque_deteccion.md`](matriz_ataque_deteccion.md) — trazabilidad
  rojo↔azul verificada (10/10 técnicas, 17 alertas).
- [`datos_muestra/`](datos_muestra/) — log de ejemplo y alertas esperadas para
  avanzar sin depender de que la Fase 1 esté corriendo.

## Motor SIEM
El detector vive en [`../entorno/siem/detector.py`](../entorno/siem/detector.py)
y corre como servicio del `docker-compose`.

```bash
cd ../entorno
docker compose up --build -d
docker compose logs -f siem                               # detección en vivo (DEMO)
docker compose run --rm siem python detector.py --once    # detección en lote (reporte)
```

## Verificación rápida sin levantar la Fase 1
Usando los datos de muestra incluidos:
```bash
LOG_PATH=fase2-blue/datos_muestra/app_muestra.jsonl \
ALERTS_PATH=/tmp/alertas_demo.jsonl \
python entorno/siem/detector.py --once
```
