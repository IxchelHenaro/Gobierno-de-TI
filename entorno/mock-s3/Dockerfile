# Simulador de bucket de objetos estilo S3 (publico a proposito). Solo stdlib.
FROM python:3.11-slim
ENV PYTHONUNBUFFERED=1
WORKDIR /srv
COPY s3.py .
RUN mkdir -p /var/log/finvia
ENV LOG_PATH=/var/log/finvia/app.jsonl
ENV PORT=9000
EXPOSE 9000
CMD ["python", "s3.py"]
