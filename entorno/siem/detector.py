"""
detector.py — Motor de detección (SIEM) del entorno finvia-staging.internal.

Ingiere el log estructurado JSON Lines que escriben las apps (/var/log/finvia/app.jsonl)
y evalua las reglas de detección del Equipo Azul. Cada regla corresponde 1:1 con un
archivo Sigma en fase2-blue/reglas_sigma/ y con una técnica MITRE ATT&CK, de modo
que exista trazabilidad rojo <-> azul (Fase 1 <-> Fase 2).

Motor deliberadamente ligero (solo stdlib) para poder "explicarlo y reproducirlo
en vivo" (regla de oro de la rúbrica). Las reglas Sigma son la versión portable
para cargar en Wazuh/Elastic; aquí se ejecuta la misma lógica en Python.

Uso:
  python detector.py --once     # procesa el log existente, imprime resumen y sale
  python detector.py            # modo continuo (tail -f) para la DEMO en vivo
"""
import argparse
import json
import os
import time
from collections import defaultdict, deque
from datetime import datetime, timezone

LOG_PATH = os.environ.get("LOG_PATH", "/var/log/finvia/app.jsonl")
ALERTS_PATH = os.environ.get("ALERTS_PATH", "/var/log/finvia/alertas.jsonl")

# Ventanas / umbrales
BRUTE_UMBRAL = int(os.environ.get("BRUTE_UMBRAL", "5"))
BRUTE_VENTANA_S = int(os.environ.get("BRUTE_VENTANA_S", "60"))
IDOR_UMBRAL = int(os.environ.get("IDOR_UMBRAL", "5"))

SEV = {"informativa": 0, "baja": 1, "media": 2, "alta": 3, "critica": 4}

# Estado para reglas con ventana temporal
_fallos_login = defaultdict(deque)      # src_ip -> deque[epoch]
_idor_ids = defaultdict(set)            # actor_sub -> {recurso_id}
_resumen = defaultdict(int)             # regla -> conteo de alertas


def _epoch(ts: str) -> float:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except Exception:
        return time.time()


def emitir_alerta(regla, sigma_id, attack, severidad, titulo, evento):
    alerta = {
        "ts_alerta": datetime.now(timezone.utc).isoformat(),
        "regla": regla, "sigma_id": sigma_id, "attack": attack,
        "severidad": severidad, "titulo": titulo,
        "src_ip": evento.get("src_ip"), "actor_sub": evento.get("actor_sub"),
        "evento_origen": evento,
    }
    _resumen[regla] += 1
    linea = json.dumps(alerta, ensure_ascii=False, default=str)
    try:
        os.makedirs(os.path.dirname(ALERTS_PATH), exist_ok=True)
        with open(ALERTS_PATH, "a", encoding="utf-8") as fh:
            fh.write(linea + "\n")
    except OSError:
        pass
    print(f"  [ALERTA/{severidad.upper():8}] {regla:14} {titulo}", flush=True)


# --------------------------------------------------------------------------- #
# Reglas de detección (1 funcion por regla)
# --------------------------------------------------------------------------- #
def r_ssrf(ev):
    # R-SSRF-001 -> Sigma finvia_ssrf_metadata -> ATT&CK T1552.005 / T1090
    if ev.get("event") == "webhook_test" and ev.get("ssrf_interno") is True:
        emitir_alerta("R-SSRF-001", "finvia_ssrf_metadata", "T1552.005", "alta",
                      f"SSRF hacia destino interno ({ev.get('target_host')})", ev)
    if ev.get("event") == "metadata_access" and ev.get("recurso") == "credenciales_iam":
        emitir_alerta("R-SSRF-001", "finvia_ssrf_metadata", "T1552.005", "critica",
                      "Exfiltracion de credenciales IAM via IMDS (SSRF confirmado)", ev)


def r_idor(ev):
    if ev.get("event") != "acceso_recurso" or ev.get("owner_match") is not False:
        return
    actor = ev.get("actor_sub")
    # R-IDOR-001 -> Sigma finvia_idor_acceso_ajeno -> ATT&CK T1190 (OWASP A01)
    # Solo exposición CONFIRMADA: el recurso ajeno existió y fue servido (200).
    if ev.get("status") == 200:
        emitir_alerta("R-IDOR-001", "finvia_idor_acceso_ajeno", "T1190", "alta",
                      f"Acceso a recurso ajeno {ev.get('recurso')}#{ev.get('recurso_id')} "
                      f"por sub={actor}", ev)
    # R-IDOR-002 -> enumeracion por volumen: cuenta sondeos a recursos ajenos
    # (incluye 404), que es la señal del barrido secuencial.
    _idor_ids[actor].add((ev.get("recurso"), ev.get("recurso_id")))
    if len(_idor_ids[actor]) == IDOR_UMBRAL:
        emitir_alerta("R-IDOR-002", "finvia_idor_enumeracion", "T1087", "alta",
                      f"Enumeracion IDOR: sub={actor} sondeo {IDOR_UMBRAL}+ recursos ajenos", ev)


def r_bruteforce(ev):
    # R-BRUTE-001 -> Sigma finvia_auth_bruteforce -> ATT&CK T1110.001
    if ev.get("event") == "auth_login" and ev.get("resultado") == "fallo":
        ip = ev.get("src_ip", "?")
        t = _epoch(ev.get("ts", ""))
        dq = _fallos_login[ip]
        dq.append(t)
        while dq and t - dq[0] > BRUTE_VENTANA_S:
            dq.popleft()
        if len(dq) == BRUTE_UMBRAL:
            emitir_alerta("R-BRUTE-001", "finvia_auth_bruteforce", "T1110.001", "alta",
                          f"{BRUTE_UMBRAL} fallos de login desde {ip} en < {BRUTE_VENTANA_S}s", ev)
    # Credential stuffing exitoso tras ráfaga de fallos
    if ev.get("event") == "auth_login" and ev.get("resultado") == "exito":
        ip = ev.get("src_ip", "?")
        if len(_fallos_login.get(ip, [])) >= BRUTE_UMBRAL - 1:
            emitir_alerta("R-BRUTE-002", "finvia_auth_bruteforce", "T1110.001", "critica",
                          f"Login EXITOSO desde {ip} tras ráfaga de fallos (posible compromiso)", ev)


def r_jwt(ev):
    # R-JWT-001 -> Sigma finvia_jwt_tampering -> ATT&CK T1550 / T1078
    if ev.get("event") == "jwt_anomalia":
        anom = ev.get("anomalia")
        if anom == "alg_none" and ev.get("resultado") == "aceptado":
            emitir_alerta("R-JWT-001", "finvia_jwt_tampering", "T1550", "critica",
                          "JWT forjado con alg=none ACEPTADO (bypass de firma)", ev)
        elif anom in ("firma_invalida", "formato_invalido", "decode_invalido"):
            emitir_alerta("R-JWT-002", "finvia_jwt_tampering", "T1550", "media",
                          f"Intento de manipulacion de JWT ({anom})", ev)


def r_admin(ev):
    # R-ADMIN-001 -> Sigma finvia_admin_access -> ATT&CK T1078 (Valid Accounts)
    if ev.get("event") == "acceso_admin" and ev.get("autorizado") is True:
        emitir_alerta("R-ADMIN-001", "finvia_admin_access", "T1078", "alta",
                      f"Acceso a export administrativo por sub={ev.get('actor_sub')} "
                      f"(rol={ev.get('rol_presentado')})", ev)


def r_s3(ev):
    # R-S3-001 -> Sigma finvia_s3_enum -> ATT&CK T1530
    if ev.get("event") == "s3_access" and ev.get("operacion") == "list" \
            and ev.get("autenticado") is False:
        emitir_alerta("R-S3-001", "finvia_s3_enum", "T1530", "media",
                      "Listado anonimo del bucket finvia-staging-assets", ev)


REGLAS = [r_ssrf, r_idor, r_bruteforce, r_jwt, r_admin, r_s3]


def procesar(ev):
    for regla in REGLAS:
        try:
            regla(ev)
        except Exception as e:
            print(f"  [error-regla] {regla.__name__}: {e}", flush=True)


def resumen_final():
    print("\n===== RESUMEN DE DETECCION (SIEM Finvia) =====", flush=True)
    if not _resumen:
        print("  Sin alertas. ¿Ya corriste los ataques de la Fase 1?", flush=True)
    for regla in sorted(_resumen):
        print(f"  {regla:14} -> {_resumen[regla]} alerta(s)", flush=True)
    print(f"  Alertas escritas en: {ALERTS_PATH}", flush=True)
    print("==============================================", flush=True)


def modo_once():
    print(f"[SIEM] Procesando {LOG_PATH} (modo --once)...", flush=True)
    if not os.path.exists(LOG_PATH):
        print(f"[SIEM] No existe {LOG_PATH}. Levanta el entorno y corre la Fase 1.", flush=True)
        return
    with open(LOG_PATH, encoding="utf-8") as fh:
        for linea in fh:
            linea = linea.strip()
            if not linea:
                continue
            try:
                procesar(json.loads(linea))
            except json.JSONDecodeError:
                continue
    resumen_final()


def modo_tail():
    print(f"[SIEM] Vigilando {LOG_PATH} en tiempo real (Ctrl-C para salir)...", flush=True)
    while not os.path.exists(LOG_PATH):
        time.sleep(1)
    with open(LOG_PATH, encoding="utf-8") as fh:
        fh.seek(0, os.SEEK_END)
        while True:
            linea = fh.readline()
            if not linea:
                time.sleep(0.5)
                continue
            try:
                procesar(json.loads(linea.strip()))
            except json.JSONDecodeError:
                continue


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true",
                    help="Procesa el log existente y sale (para CI/trazabilidad).")
    args = ap.parse_args()
    if args.once:
        modo_once()
    else:
        modo_tail()
