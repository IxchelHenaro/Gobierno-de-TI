"""
mock-metadata — Simulador del servicio de metadatos de instancia (IMDS) estilo AWS.

Representa el endpoint 169.254.169.254 que existiría en una instancia EC2 real.
En este laboratorio es alcanzable como host 'metadata.finvia.internal' dentro de
la red Docker. Es el objetivo jugoso del SSRF (FINV-001): quien logre que la API
de pagos consulte este servicio obtiene credenciales IAM temporales (ficticias)
-> MITRE ATT&CK T1552.005 (Cloud Instance Metadata API).

Credenciales 100% ficticias. Sin dependencias externas (solo stdlib).
"""
import json
import os
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = os.environ.get("LOG_PATH", "/var/log/finvia/app.jsonl")

ROLE = "finvia-staging-role"
CREDS = {
    "Code": "Success",
    "Type": "AWS-HMAC",
    "AccessKeyId": "ASIA5STAGINGFINVIA00",
    "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYLABEXAMPLEKEY",
    "Token": "FwoGZXIvYXdzE...FICTICIO-STAGING-TOKEN...==",
    "Expiration": (datetime.now(timezone.utc) + timedelta(hours=6)).isoformat(),
}


def _log(event, **f):
    rec = {"ts": datetime.now(timezone.utc).isoformat(), "service": "mock-metadata",
           "event": event}
    rec.update(f)
    line = json.dumps(rec, ensure_ascii=False)
    try:
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass
    print(line, flush=True)


class Handler(BaseHTTPRequestHandler):
    def _send(self, body, code=200, ctype="text/plain"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = self.path.split("?")[0]
        src = self.client_address[0]
        base = "/latest/meta-data/iam/security-credentials"
        if p in ("/", "/latest/meta-data/", "/latest/meta-data"):
            self._send("instance-id\niam/\nhostname\n")
        elif p == "/latest/meta-data/instance-id":
            self._send("i-0finviastaging01")
        elif p in (base, base + "/"):
            _log("metadata_access", src_ip=src, path=p, recurso="lista_roles")
            self._send(ROLE)
        elif p == f"{base}/{ROLE}":
            _log("metadata_access", src_ip=src, path=p, recurso="credenciales_iam",
                 severidad="critico")
            self._send(json.dumps(CREDS, indent=2), ctype="application/json")
        else:
            self._send("not found", code=404)

    def log_message(self, *a):  # silenciar el log por defecto
        return


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "80"))
    print(f"[mock-metadata] IMDS simulado escuchando en :{port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
