#!/usr/bin/env python3
"""
00_recon.py — Reconocimiento (PTES: Intelligence Gathering / OWASP WSTG-INFO).

Mapea la superficie de la API de pagos de Finvia sin explotar todavía:
identifica endpoints vivos, el banner del servidor y el comportamiento de
autenticación. Todo contra el entorno autorizado.
"""
import requests
from comun import BASE_URL, esperar_servicio, guardar_evidencia, titulo

ENDPOINTS = [
    ("GET", "/api/health"),
    ("GET", "/"),
    ("POST", "/api/auth/login"),
    ("GET", "/api/usuarios/1"),
    ("GET", "/api/cuentas/1001/transacciones"),
    ("POST", "/api/webhooks/probar"),
    ("GET", "/api/admin/export"),
]


def main():
    titulo("FASE 1 · RECONOCIMIENTO de finvia-staging.internal")
    if not esperar_servicio():
        print("  [!] El servicio no responde. ¿Levantaste el entorno?")
        return
    hallazgos = []
    for metodo, ruta in ENDPOINTS:
        try:
            r = requests.request(metodo, f"{BASE_URL}{ruta}", timeout=4)
            server = r.headers.get("Server", "?")
            print(f"  {metodo:4} {ruta:40} -> {r.status_code}  (Server: {server})")
            hallazgos.append({"metodo": metodo, "ruta": ruta,
                              "status": r.status_code, "server": server})
        except requests.RequestException as e:
            print(f"  {metodo:4} {ruta:40} -> ERROR {e}")
    print("\n  Observaciones:")
    print("  - /api/usuarios/<id> y /api/cuentas/<id>/transacciones exigen token "
          "pero no verifican propiedad (candidato a IDOR).")
    print("  - /api/webhooks/probar hace peticiones del lado del servidor "
          "(candidato a SSRF).")
    print("  - /api/auth/login no muestra bloqueo tras fallos (candidato a fuerza bruta).")
    guardar_evidencia("recon_superficie", {"base_url": BASE_URL, "endpoints": hallazgos})


if __name__ == "__main__":
    main()
