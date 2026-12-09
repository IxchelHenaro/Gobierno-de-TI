# Simulador de metadatos de instancia (IMDS). Solo stdlib de Python.
FROM python:3.11-slim
ENV PYTHONUNBUFFERED=1
WORKDIR /srv
COPY metadata.py .
RUN mkdir -p /var/log/finvia
ENV LOG_PATH=/var/log/finvia/app.jsonl
ENV PORT=80
EXPOSE 80
CMD ["python", "metadata.py"]
