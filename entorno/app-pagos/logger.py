"""
logger.py — Registro estructurado en JSON Lines para el entorno finvia-staging.internal.

Todas las apps del laboratorio escriben una línea JSON por evento en un archivo
compartido (volumen Docker). El SIEM de la Fase 2 lee ese archivo para detectar
los ataques de la Fase 1. Mantener el esquema de campos estable es lo que hace
posible la trazabilidad rojo <-> azul.
"""
import json
import os
import sys
import threading
from datetime import datetime, timezone

_LOCK = threading.Lock()
LOG_PATH = os.environ.get("LOG_PATH", "/var/log/finvia/app.jsonl")
SERVICE = os.environ.get("SERVICE_NAME", "app-pagos")


def _ensure_dir(path: str) -> None:
    d = os.path.dirname(path)
    if d and not os.path.isdir(d):
        try:
            os.makedirs(d, exist_ok=True)
        except OSError:
            pass


def log_event(event: str, **fields) -> None:
    """Escribe un evento como una línea JSON. Nunca lanza excepción hacia la app."""
    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "service": SERVICE,
        "event": event,
    }
    record.update(fields)
    line = json.dumps(record, ensure_ascii=False, default=str)
    try:
        with _LOCK:
            _ensure_dir(LOG_PATH)
            with open(LOG_PATH, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
    except OSError:
        # Si el volumen de logs falla, al menos emitimos a stderr para no perder la señal.
        print(line, file=sys.stderr, flush=True)
    # Copia a stdout: útil para `docker compose logs` durante la DEMO en vivo.
    print(line, flush=True)
