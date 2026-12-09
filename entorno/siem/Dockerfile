# SIEM / motor de deteccion del Equipo Azul. Solo stdlib de Python.
FROM python:3.11-slim
ENV PYTHONUNBUFFERED=1
WORKDIR /siem
COPY detector.py .
RUN mkdir -p /var/log/finvia
ENV LOG_PATH=/var/log/finvia/app.jsonl
ENV ALERTS_PATH=/var/log/finvia/alertas.jsonl
# Modo continuo por defecto; para lote usar:  docker compose run siem python detector.py --once
CMD ["python", "detector.py"]
