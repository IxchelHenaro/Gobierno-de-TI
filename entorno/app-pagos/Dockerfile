# API de pagos + portal de clientes (entorno de laboratorio, vulnerable a propósito)
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1
WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Carpeta de datos (SQLite) y de logs compartidos con el SIEM.
RUN mkdir -p /data /var/log/finvia
ENV DB_PATH=/data/finvia.db
ENV LOG_PATH=/var/log/finvia/app.jsonl
ENV SERVICE_NAME=app-pagos
ENV PORT=8080

EXPOSE 8080
# Gunicorn con 1 worker para que el SQLite de laboratorio no compita por escritura.
RUN pip install --no-cache-dir gunicorn==22.0.0
CMD ["gunicorn", "-w", "1", "-b", "0.0.0.0:8080", "--access-logfile", "-", "app:app"]
