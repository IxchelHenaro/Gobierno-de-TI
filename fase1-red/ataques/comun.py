"""
comun.py — Utilidades compartidas por los scripts de ataque de la Fase 1.

ENTORNO AUTORIZADO ÚNICAMENTE (finvia-staging.internal). Uso académico.
Los scripts leen las URLs de variables de entorno para funcionar tanto desde
el host (localhost) como desde el contenedor 'atacante' (nombres de servicio).
"""
import base64
import json
import os
import time
from datetime import datetime, timezone

import requests

BASE_URL = os.environ.get("BASE_URL", "http://localhost:8080")
META_URL = os.environ.get("META_URL", "http://metadata.finvia.internal")
S3_URL = os.environ.get("S3_URL", "http://mock-s3:9000")

EVID_DIR = os.path.join(os.path.dirname(__file__), "..", "evidencias")


def guardar_evidencia(nombre: str, datos: dict) -> str:
    os.makedirs(EVID_DIR, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    ruta = os.path.join(EVID_DIR, f"{stamp}_{nombre}.json")
    datos["_capturado"] = datetime.now(timezone.utc).isoformat()
    with open(ruta, "w", encoding="utf-8") as fh:
        json.dump(datos, fh, ensure_ascii=False, indent=2, default=str)
    print(f"    [evidencia] {os.path.relpath(ruta)}")
    return ruta


def login(email: str, password: str) -> str | None:
    r = requests.post(f"{BASE_URL}/api/auth/login",
                      json={"email": email, "password": password}, timeout=5)
    if r.status_code == 200:
        return r.json()["token"]
    return None


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def titulo(texto: str):
    print("\n" + "=" * 70)
    print(f"  {texto}")
    print("=" * 70)


def esperar_servicio(intentos=30):
    for _ in range(intentos):
        try:
            if requests.get(f"{BASE_URL}/api/health", timeout=2).status_code == 200:
                return True
        except requests.RequestException:
            pass
        time.sleep(1)
    return False
