"""
db.py — Base de datos SQLite del entorno de laboratorio de Finvia (staging).

Datos 100% ficticios. CLABEs, correos, saldos y claves son de prueba y solo
existen dentro del contenedor. El seed es idempotente: se recrea al levantar.

NOTA DE SEGURIDAD (intencional para el laboratorio): las contraseñas se guardan
con un hash débil y sin sal (SHA-1) y hay un usuario administrador con contraseña
adivinable. Esto habilita el hallazgo FINV-003 (fuerza bruta / sin límite de
intentos). En producción jamás se haría así.
"""
import hashlib
import os
import sqlite3

DB_PATH = os.environ.get("DB_PATH", "/data/finvia.db")


def _hash(password: str) -> str:
    # VULN (intencional): SHA-1 sin sal. Reversible por diccionario/rainbow tables.
    return "sha1$" + hashlib.sha1(password.encode()).hexdigest()


def verify_password(password: str, stored: str) -> bool:
    return _hash(password) == stored


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# --- Datos semilla (ficticios) --------------------------------------------------
# usuario: (id, email, password_plano, nombre, rol, api_key)
USUARIOS = [
    (1, "ana.torres@cliente.finvia.mx", "Primavera2024", "Ana Torres", "cliente", "fv_live_ana_7f3a"),
    (2, "luis.marin@cliente.finvia.mx", "Rayo.2023!", "Luis Marin", "cliente", "fv_live_luis_9b2c"),
    (3, "carla.ibanez@cliente.finvia.mx", "colibri-azul", "Carla Ibanez", "cliente", "fv_live_carla_1d4e"),
    # VULN (intencional): contraseña de administrador adivinable -> FINV-003
    (99, "soporte@finvia.mx", "Finvia123", "Soporte Finvia", "admin", "fv_live_admin_0000"),
]

# cuenta: (id, usuario_id, clabe, saldo_centavos, moneda)
CUENTAS = [
    (1001, 1, "646180111700000011", 1534200, "MXN"),
    (1002, 2, "646180111700000022", 89050, "MXN"),
    (1003, 3, "646180111700000033", 4201999, "MXN"),
    (1099, 99, "646180111700009999", 100, "MXN"),
]

# pago: (id, cuenta_origen, cuenta_destino, monto_centavos, estado, concepto)
PAGOS = [
    (50001, 1001, 1002, 25000, "liquidado", "Pago servicios"),
    (50002, 1002, 1003, 12000, "liquidado", "Reembolso"),
    (50003, 1003, 1001, 500000, "liquidado", "Deposito nomina"),
    (50004, 1001, 1003, 7800, "pendiente", "Suscripcion"),
    (50005, 1003, 1002, 999999, "liquidado", "Transferencia"),
]


def init_db() -> None:
    first = not os.path.exists(DB_PATH) or os.environ.get("RESEED") == "1"
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_conn()
    cur = conn.cursor()
    cur.executescript(
        """
        DROP TABLE IF EXISTS pagos;
        DROP TABLE IF EXISTS cuentas;
        DROP TABLE IF EXISTS usuarios;

        CREATE TABLE usuarios (
            id INTEGER PRIMARY KEY,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            nombre TEXT NOT NULL,
            rol TEXT NOT NULL DEFAULT 'cliente',
            api_key TEXT NOT NULL
        );
        CREATE TABLE cuentas (
            id INTEGER PRIMARY KEY,
            usuario_id INTEGER NOT NULL REFERENCES usuarios(id),
            clabe TEXT NOT NULL,
            saldo_centavos INTEGER NOT NULL DEFAULT 0,
            moneda TEXT NOT NULL DEFAULT 'MXN'
        );
        CREATE TABLE pagos (
            id INTEGER PRIMARY KEY,
            cuenta_origen INTEGER NOT NULL REFERENCES cuentas(id),
            cuenta_destino INTEGER NOT NULL REFERENCES cuentas(id),
            monto_centavos INTEGER NOT NULL,
            estado TEXT NOT NULL,
            concepto TEXT
        );
        """
    )
    for u in USUARIOS:
        cur.execute(
            "INSERT INTO usuarios (id,email,password_hash,nombre,rol,api_key) VALUES (?,?,?,?,?,?)",
            (u[0], u[1], _hash(u[2]), u[3], u[4], u[5]),
        )
    cur.executemany(
        "INSERT INTO cuentas (id,usuario_id,clabe,saldo_centavos,moneda) VALUES (?,?,?,?,?)",
        CUENTAS,
    )
    cur.executemany(
        "INSERT INTO pagos (id,cuenta_origen,cuenta_destino,monto_centavos,estado,concepto) VALUES (?,?,?,?,?,?)",
        PAGOS,
    )
    conn.commit()
    conn.close()
    if first:
        print(f"[db] Base inicializada en {DB_PATH} con {len(USUARIOS)} usuarios.", flush=True)
