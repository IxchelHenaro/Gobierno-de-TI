# Guion de la DEMO en vivo (12 minutos) — Equipo 10

Objetivo: demostrar el ciclo completo **rojo → azul → gobierno** sobre
`finvia-staging.internal`, cumpliendo la regla de oro (todo reproducible en vivo).
Reparto de voz: cada integrante expone su fase.

## Preparación (antes de iniciar el cronómetro)
```bash
cd entorno && docker compose up --build -d      # dejar levantado
docker compose logs -f siem                      # terminal B visible (Equipo Azul)
```

## Minuto a minuto
| Tiempo | Quién | Contenido |
|---|---|---|
| 0:00–1:30 | Ixchel | **Contexto y alcance.** Finvia, entorno autorizado, regla de ética, arquitectura del laboratorio (un diagrama). |
| 1:30–5:00 | Ixchel | **Fase 1 en vivo.** `docker compose --profile rojo run --rm atacante ./run_all.sh`. Mostrar: IDOR (datos ajenos), **SSRF robando credenciales IAM** (runbook crítico), fuerza bruta (admin en segundos), JWT alg=none → export admin. Señalar CVSS y ATT&CK. |
| 5:00–8:00 | Santiago | **Fase 2 en vivo.** En la terminal B, mostrar cómo el SIEM dispara alertas en tiempo real para cada ataque. Abrir una regla Sigma. Mostrar la **matriz de trazabilidad** (10/10 técnicas, 17 alertas). Resumir el IRP (playbook del incidente SSRF). |
| 8:00–11:00 | Axel | **Fase 3.** Registro de riesgos (R-01/R-02 críticos, apetito ≤90 d), controles ISO 27001:2022/NIST CSF que remedian cada hallazgo, y la **arquitectura Zero Trust** objetivo (diagrama antes/después). |
| 11:00–12:00 | Los 3 | **Cierre y preguntas.** Recomendaciones priorizadas para la dirección; "Uso de IA"; preguntas individuales. |

## Plan B (si Docker falla en la máquina de exposición)
Ejecutar la verificación con datos de muestra (no requiere levantar la Fase 1):
```bash
LOG_PATH=fase2-blue/datos_muestra/app_muestra.jsonl \
ALERTS_PATH=/tmp/alertas_demo.jsonl \
python entorno/siem/detector.py --once
```
Esto reproduce las 8 reglas disparando. Tener además abiertas las evidencias en
`fase1-red/evidencias/` y el `runbook_critico.md`.

## Mensajes clave (para preguntas individuales)
- **Ixchel:** por qué el SSRF es crítico en una fintech (pivote a nube) y cómo se reproduce.
- **Santiago:** cómo una técnica ATT&CK se convierte en una regla Sigma y en una alerta.
- **Axel:** cómo cada riesgo se trata dentro del apetito (≤90 d) y qué principio Zero Trust lo elimina.
