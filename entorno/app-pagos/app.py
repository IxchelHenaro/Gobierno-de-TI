"""
app.py — API de pagos y portal de clientes de Finvia (entorno de STAGING, ficticio).

           ####  ENTORNO DE LABORATORIO AUTORIZADO  ####
Esta aplicación contiene vulnerabilidades INTENCIONALES para el proyecto
integrador de Computer Security (6CV1, ESCOM-IPN). No desplegar fuera del
laboratorio. Datos y credenciales 100% ficticios.

Vulnerabilidades plantadas (ver fase1-red/hallazgos/):
  FINV-001  SSRF en /api/webhooks/probar (sin lista blanca de destinos).
  FINV-002  IDOR en /api/usuarios/<id> y /api/cuentas/<id>/transacciones.
  FINV-003  Sin límite de intentos en /api/auth/login (fuerza bruta).
  FINV-004  JWT con secreto débil y aceptación de alg=none.
  FINV-005  Endpoint administrativo que confía solo en el claim 'rol' del JWT.
"""
import ipaddress
import os
import socket
from urllib.parse import urlparse

import requests
from flask import Flask, Response, g, jsonify, render_template, request

import auth
import db
from logger import log_event

app = Flask(__name__)
db.init_db()

WEBHOOK_TIMEOUT = float(os.environ.get("WEBHOOK_TIMEOUT", "3"))


# --------------------------------------------------------------------------- #
# Utilidades
# --------------------------------------------------------------------------- #
def client_ip() -> str:
    xff = request.headers.get("X-Forwarded-For")
    if xff:
        return xff.split(",")[0].strip()
    return request.remote_addr or "0.0.0.0"


def es_destino_interno(url: str) -> tuple[bool, str]:
    """Clasifica si una URL apunta a infraestructura interna/metadata (para el log).
    Sirve a la detección (Fase 2); la app realiza la petición de todos modos (la vuln)."""
    try:
        host = urlparse(url).hostname or ""
    except Exception:
        return False, ""
    nombres_sensibles = {"metadata.finvia.internal", "169.254.169.254",
                         "mock-metadata", "mock-s3", "localhost", "metadata"}
    if host in nombres_sensibles:
        return True, host
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(host))
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return True, host
    except Exception:
        pass
    return False, host


def usuario_actual() -> dict | None:
    """Lee y verifica el Bearer token; registra anomalías de JWT para el SIEM."""
    authz = request.headers.get("Authorization", "")
    if not authz.startswith("Bearer "):
        return None
    token = authz[7:].strip()
    payload, anomalia = auth.verificar_token(token)
    if anomalia and anomalia != "alg_none":
        log_event("jwt_anomalia", src_ip=client_ip(), path=request.path,
                  anomalia=anomalia, resultado="rechazado")
        return None
    if anomalia == "alg_none":
        # Token forjado sin firma: se ACEPTA (vuln) pero se marca.
        log_event("jwt_anomalia", src_ip=client_ip(), path=request.path,
                  anomalia="alg_none", sub=payload.get("sub"),
                  rol=payload.get("rol"), resultado="aceptado")
    return payload


# --------------------------------------------------------------------------- #
# Portal web (versión de pruebas)
# --------------------------------------------------------------------------- #
@app.get("/")
def index():
    return render_template("index.html")


@app.get("/dashboard")
def dashboard():
    return render_template("dashboard.html")


@app.get("/api/health")
def health():
    return jsonify(status="ok", entorno="finvia-staging.internal")


# --------------------------------------------------------------------------- #
# Autenticacion  (FINV-003: sin rate limiting / FINV-004: JWT)
# --------------------------------------------------------------------------- #
@app.post("/api/auth/login")
def login():
    data = request.get_json(silent=True) or request.form
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM usuarios WHERE email = ?", (email,)).fetchone()
    conn.close()

    ok = bool(row) and db.verify_password(password, row["password_hash"])
    # VULN FINV-003: no hay contador de intentos, ni bloqueo, ni captcha, ni backoff.
    log_event("auth_login", src_ip=client_ip(), email=email,
              resultado="exito" if ok else "fallo",
              user_agent=request.headers.get("User-Agent", ""))
    if not ok:
        return jsonify(error="credenciales invalidas"), 401

    token = auth.emitir_token(row["id"], row["rol"], row["email"])
    return jsonify(token=token, rol=row["rol"], nombre=row["nombre"])


# --------------------------------------------------------------------------- #
# IDOR  (FINV-002)
# --------------------------------------------------------------------------- #
@app.get("/api/usuarios/<int:uid>")
def ver_usuario(uid: int):
    actor = usuario_actual()
    if not actor:
        return jsonify(error="no autenticado"), 401
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM usuarios WHERE id = ?", (uid,)).fetchone()
    conn.close()
    owner_match = actor.get("sub") == uid
    # VULN FINV-002: se entrega el recurso aunque owner_match sea False.
    log_event("acceso_recurso", src_ip=client_ip(), actor_sub=actor.get("sub"),
              recurso="usuario", recurso_id=uid, owner_match=owner_match,
              status=200 if row else 404)
    if not row:
        return jsonify(error="no existe"), 404
    return jsonify(id=row["id"], email=row["email"], nombre=row["nombre"],
                   rol=row["rol"], api_key=row["api_key"])


@app.get("/api/cuentas/<int:cid>/transacciones")
def transacciones(cid: int):
    actor = usuario_actual()
    if not actor:
        return jsonify(error="no autenticado"), 401
    conn = db.get_conn()
    cuenta = conn.execute("SELECT * FROM cuentas WHERE id = ?", (cid,)).fetchone()
    pagos = conn.execute(
        "SELECT * FROM pagos WHERE cuenta_origen = ? OR cuenta_destino = ? ORDER BY id",
        (cid, cid)).fetchall()
    conn.close()
    dueno = cuenta["usuario_id"] if cuenta else None
    owner_match = dueno == actor.get("sub")
    # VULN FINV-002: sin verificar que la cuenta pertenezca al actor.
    log_event("acceso_recurso", src_ip=client_ip(), actor_sub=actor.get("sub"),
              recurso="cuenta_transacciones", recurso_id=cid, owner_match=owner_match,
              status=200 if cuenta else 404)
    if not cuenta:
        return jsonify(error="no existe"), 404
    return jsonify(
        cuenta_id=cuenta["id"], clabe=cuenta["clabe"],
        saldo=cuenta["saldo_centavos"] / 100, moneda=cuenta["moneda"],
        transacciones=[dict(p) for p in pagos])


# --------------------------------------------------------------------------- #
# SSRF  (FINV-001)
# --------------------------------------------------------------------------- #
@app.post("/api/webhooks/probar")
def probar_webhook():
    actor = usuario_actual()
    if not actor:
        return jsonify(error="no autenticado"), 401
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    if not url:
        return jsonify(error="falta 'url'"), 400

    interno, host = es_destino_interno(url)
    # VULN FINV-001: sin lista blanca; se consulta cualquier URL del lado del servidor.
    log_event("webhook_test", src_ip=client_ip(), actor_sub=actor.get("sub"),
              target_url=url, target_host=host, ssrf_interno=interno)
    try:
        r = requests.get(url, timeout=WEBHOOK_TIMEOUT, allow_redirects=True)
        cuerpo = r.text[:4096]
        return jsonify(status_code=r.status_code, cuerpo=cuerpo)
    except Exception as e:
        return jsonify(error=f"no se pudo contactar el destino: {e}"), 502


# --------------------------------------------------------------------------- #
# Endpoint administrativo  (FINV-005: confia solo en el claim 'rol')
# --------------------------------------------------------------------------- #
@app.get("/api/admin/export")
def admin_export():
    actor = usuario_actual()
    if not actor:
        return jsonify(error="no autenticado"), 401
    es_admin = actor.get("rol") == "admin"
    log_event("acceso_admin", src_ip=client_ip(), actor_sub=actor.get("sub"),
              rol_presentado=actor.get("rol"), autorizado=es_admin)
    # VULN FINV-005: la única barrera es el claim 'rol' del JWT (forjable via FINV-004b).
    if not es_admin:
        return jsonify(error="requiere rol admin"), 403
    conn = db.get_conn()
    usuarios = [dict(r) for r in conn.execute("SELECT id,email,nombre,rol,api_key FROM usuarios")]
    cuentas = [dict(r) for r in conn.execute("SELECT * FROM cuentas")]
    conn.close()
    return jsonify(export="finvia-staging", usuarios=usuarios, cuentas=cuentas)


@app.after_request
def acceso_log(resp: Response):
    # Bitacora de acceso de bajo nivel (complementa los eventos de seguridad).
    if request.path.startswith("/api/"):
        log_event("http_access", src_ip=client_ip(), method=request.method,
                  path=request.full_path.rstrip("?"), status=resp.status_code)
    return resp


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    app.run(host="0.0.0.0", port=port)
