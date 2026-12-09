"""
mock-s3 — Simulador mínimo de un bucket de objetos estilo S3: 'finvia-staging-assets'.

Config INTENCIONALMENTE insegura (FINV-005): el listado del bucket y la descarga
de objetos NO requieren autenticación (bucket "público"). Es alcanzable desde la
red interna y, por tanto, también vía SSRF (FINV-001).
MITRE ATT&CK: T1530 (Data from Cloud Storage).

Objetos ficticios. Sin dependencias externas (solo stdlib).
"""
import json
import os
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = os.environ.get("LOG_PATH", "/var/log/finvia/app.jsonl")
BUCKET = "finvia-staging-assets"

OBJETOS = {
    "config/app.env": "DB_PASSWORD=stg_Finvia_2026\nJWT_SECRET=finvia\nSTRIPE_TEST_KEY=sk_test_FICTICIO\n",
    "backups/clientes_muestra.csv": "id,email,clabe\n1,ana.torres@cliente.finvia.mx,646180111700000011\n",
    "public/logo.svg": "<svg xmlns='http://www.w3.org/2000/svg'></svg>",
}


def _log(event, **f):
    rec = {"ts": datetime.now(timezone.utc).isoformat(), "service": "mock-s3",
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
    def _send(self, body, code=200, ctype="application/json"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = self.path.split("?")[0].strip("/")
        src = self.client_address[0]
        autenticado = "Authorization" in self.headers
        if p in (BUCKET, ""):
            # VULN FINV-005: listado anonimo del bucket.
            _log("s3_access", src_ip=src, bucket=BUCKET, operacion="list",
                 autenticado=autenticado, objetos=len(OBJETOS))
            self._send(json.dumps({"bucket": BUCKET, "objetos": list(OBJETOS)}, indent=2))
        elif p.startswith(BUCKET + "/"):
            key = p[len(BUCKET) + 1:]
            if key in OBJETOS:
                _log("s3_access", src_ip=src, bucket=BUCKET, operacion="get",
                     objeto=key, autenticado=autenticado)
                self._send(OBJETOS[key], ctype="text/plain")
            else:
                self._send(json.dumps({"error": "NoSuchKey"}), code=404)
        else:
            self._send(json.dumps({"error": "NoSuchBucket"}), code=404)

    def log_message(self, *a):
        return


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "9000"))
    print(f"[mock-s3] bucket {BUCKET} (publico) escuchando en :{port}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
