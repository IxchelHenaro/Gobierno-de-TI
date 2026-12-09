"""
auth.py — Emisión y verificación de JWT para la API de pagos.

Vulnerabilidades intencionales del laboratorio:
  * FINV-004a: el secreto de firma HS256 es débil y está "hardcodeado" ("finvia").
  * FINV-004b: el verificador acepta tokens con alg="none" (sin firma), lo que
    permite forjar cualquier identidad/rol. Clásico "JWT alg=none".

Se implementa la verificación a mano (en vez de solo PyJWT.decode) para que el
fallo sea explícito, explicable y reproducible en vivo durante la DEMO.
"""
import base64
import hashlib
import hmac
import json
import os
import time

# VULN FINV-004a: secreto débil y conocido.
JWT_SECRET = os.environ.get("JWT_SECRET", "finvia")
JWT_TTL = int(os.environ.get("JWT_TTL", "3600"))


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(seg: str) -> bytes:
    pad = "=" * (-len(seg) % 4)
    return base64.urlsafe_b64decode(seg + pad)


def emitir_token(sub: int, rol: str, email: str) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"sub": sub, "rol": rol, "email": email, "iat": int(time.time()),
               "exp": int(time.time()) + JWT_TTL}
    h = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url(json.dumps(payload, separators=(",", ":")).encode())
    firma = hmac.new(JWT_SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url(firma)}"


def verificar_token(token: str) -> tuple[dict | None, str | None]:
    """
    Devuelve (payload, anomalia). anomalia != None cuando la verificación
    detectó algo sospechoso (se registra para el SIEM aunque el token se acepte).
    """
    try:
        h_seg, p_seg, s_seg = token.split(".")
    except ValueError:
        return None, "formato_invalido"

    try:
        header = json.loads(_b64url_decode(h_seg))
        payload = json.loads(_b64url_decode(p_seg))
    except Exception:
        return None, "decode_invalido"

    alg = header.get("alg", "")

    # VULN FINV-004b: se acepta alg=none sin verificar firma.
    if alg.lower() == "none":
        if int(payload.get("exp", 0)) < int(time.time()):
            return None, "expirado"
        return payload, "alg_none"  # ACEPTADO pero marcado como anomalía

    # Camino "normal": HS256 con secreto débil.
    esperado = _b64url(hmac.new(JWT_SECRET.encode(), f"{h_seg}.{p_seg}".encode(),
                               hashlib.sha256).digest())
    if not hmac.compare_digest(esperado, s_seg):
        return None, "firma_invalida"
    if int(payload.get("exp", 0)) < int(time.time()):
        return None, "expirado"
    return payload, None
