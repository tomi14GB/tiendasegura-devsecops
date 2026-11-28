"""
TiendaSegura - Versión CORREGIDA (hardening DevSecOps)
OCY1102 Ciberseguridad en Desarrollo - Evaluación Parcial 3 - Duoc UC

Cada corrección está marcada con un comentario "[FIX-XX]" que coincide con la
tabla de vulnerabilidades del informe (Desarrollo_EV3).

Variables de entorno soportadas:
  SECRET_KEY            Clave de firma de la sesión (obligatoria en producción).
  ADMIN_PASSWORD        Contraseña inicial del usuario admin (si no se define,
                        se genera una aleatoria y el admin queda inutilizable).
  PAGOS_API_KEY         API key del proveedor de pagos (nunca se expone).
  ALLOWED_IMAGE_HOSTS   Hosts permitidos en /vista-previa (separados por coma).
  SESSION_COOKIE_SECURE 1 si la app se publica detrás de HTTPS.
  DATA_DIR              Carpeta de datos (por defecto ./data).
  APP_HOST / APP_PORT   Interfaz y puerto para "python app.py".
  LOG_LEVEL             Nivel de log (por defecto INFO).
"""
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import sqlite3
import subprocess  # nosec B404 - uso controlado: lista de argumentos, sin shell y host validado
import time
from collections import defaultdict, deque
from functools import wraps
from threading import Lock
from urllib.parse import urlparse

import requests
from flask import Flask, abort, g, redirect, render_template_string, request, session
from markupsafe import escape
from prometheus_client import Counter
from prometheus_flask_exporter import PrometheusMetrics
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import safe_join

app = Flask(__name__)

# ---------------------------------------------------------------------------
# Configuración
# ---------------------------------------------------------------------------
# [FIX-01] Secreto fuera del código: se lee de una variable de entorno.
# [FIX-02] Cookie de sesión HttpOnly + SameSite (+ Secure detrás de HTTPS).
# [FIX-03] Modo debug desactivado (el depurador de Werkzeug permite RCE).
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=1800,
    MAX_CONTENT_LENGTH=16 * 1024,
    DEBUG=False,
)

DATA_DIR = os.environ.get("DATA_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"))
DB_PATH = os.path.join(DATA_DIR, "tienda.db")
FACTURAS_DIR = os.path.join(DATA_DIR, "facturas")

# [FIX-04] Credenciales y API keys fuera del código fuente.
ADMIN_USER = "admin"
ADMIN_PASS = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(24)
API_KEY_PAGOS = os.environ.get("PAGOS_API_KEY", "")
ALLOWED_IMAGE_HOSTS = {
    h.strip().lower()
    for h in os.environ.get("ALLOWED_IMAGE_HOSTS", "images.tiendasegura.cl,cdn.tiendasegura.cl").split(",")
    if h.strip()
}

# [FIX-05] Log en nivel INFO y sin datos sensibles (nunca contraseñas).
logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("tiendasegura")

# Métricas para Prometheus / Grafana (endpoint /metrics)
metrics = PrometheusMetrics(app)
metrics.info("tiendasegura_info", "Información de la aplicación", version="1.1.0-secure")
LOGIN_OK = Counter("tiendasegura_login_exitoso_total", "Logins exitosos")
LOGIN_FAIL = Counter("tiendasegura_login_fallido_total", "Logins fallidos")
# [FIX-20] Métrica de eventos de seguridad para la monitorización en Grafana.
EVENTOS_SEG = Counter(
    "tiendasegura_eventos_seguridad_total",
    "Intentos de ataque detectados y bloqueados por la aplicación",
    ["tipo"],
)
TIPOS_EVENTO = ("csrf", "acceso_denegado", "fuerza_bruta", "idor", "inyeccion_comandos",
                "path_traversal", "deserializacion", "ssrf")
for _tipo in TIPOS_EVENTO:  # series en 0 para que Grafana las muestre desde el inicio
    EVENTOS_SEG.labels(tipo=_tipo)


def _limpiar(texto, largo=200):
    """Evita inyección de logs (CWE-117): quita saltos de línea y recorta."""
    return re.sub(r"[\r\n\t]", " ", str(texto))[:largo]


def evento_seguridad(tipo, detalle=""):
    EVENTOS_SEG.labels(tipo=tipo).inc()
    log.warning(
        "SECURITY_EVENT tipo=%s ip=%s metodo=%s ruta=%s usuario=%s detalle=%s",
        tipo, request.remote_addr, request.method, _limpiar(request.path),
        _limpiar(session.get("usuario", "-")), _limpiar(detalle),
    )


# ---------------------------------------------------------------------------
# Base de datos
# ---------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


# [FIX-06] Contraseñas con hash lento y con sal (scrypt/pbkdf2) en vez de MD5.
def hash_password(texto):
    return generate_password_hash(texto)


def init_db():
    os.makedirs(FACTURAS_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.executescript(
        """
        DROP TABLE IF EXISTS usuarios;
        DROP TABLE IF EXISTS productos;
        DROP TABLE IF EXISTS comentarios;
        CREATE TABLE usuarios (id INTEGER PRIMARY KEY, usuario TEXT UNIQUE, password TEXT,
                               email TEXT, rut TEXT, tarjeta TEXT, rol TEXT);
        CREATE TABLE productos (id INTEGER PRIMARY KEY, nombre TEXT, precio INTEGER);
        CREATE TABLE comentarios (id INTEGER PRIMARY KEY, autor TEXT, texto TEXT);
        """
    )
    # [FIX-07] Minimización de datos: solo se guardan los últimos 4 dígitos de la
    # tarjeta (PCI DSS prohíbe almacenar el PAN completo en texto claro).
    usuarios = [
        (1, ADMIN_USER, hash_password(ADMIN_PASS), "admin@tiendasegura.cl", "11.111.111-1", "1111", "admin"),
        (2, "jperez", hash_password("123456"), "jperez@correo.cl", "12.345.678-9", "0004", "cliente"),
        (3, "mgonzalez", hash_password("password"), "mgonzalez@correo.cl", "9.876.543-2", "0009", "cliente"),
    ]
    c.executemany("INSERT INTO usuarios VALUES (?,?,?,?,?,?,?)", usuarios)
    productos = [
        (1, "Zapatilla Running", 49990),
        (2, "Zapato Formal", 59990),
        (3, "Sandalia Verano", 19990),
        (4, "Bota Trekking", 89990),
    ]
    c.executemany("INSERT INTO productos VALUES (?,?,?)", productos)
    conn.commit()
    conn.close()
    for i in (1, 2, 3):
        with open(os.path.join(FACTURAS_DIR, f"factura_{i}.txt"), "w", encoding="utf-8") as f:
            f.write(f"Factura N° {1000 + i} - TiendaSegura\n")


# ---------------------------------------------------------------------------
# Controles transversales
# ---------------------------------------------------------------------------
# [FIX-08] Protección CSRF con token por sesión en todos los formularios POST.
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


def csrf_field():
    return f'<input type="hidden" name="_csrf" value="{csrf_token()}">'


@app.before_request
def proteger_csrf():
    if request.method == "POST":
        esperado = session.get("_csrf")
        recibido = request.form.get("_csrf", "")
        if not esperado or not recibido or not secrets.compare_digest(esperado, recibido):
            evento_seguridad("csrf", "token CSRF ausente o inválido")
            abort(400)


# [FIX-09] Cabeceras de seguridad HTTP (CSP, anti-clickjacking, nosniff, etc.).
@app.after_request
def cabeceras_seguridad(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Cache-Control"] = "no-store"
    if app.config["SESSION_COOKIE_SECURE"]:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp


# [FIX-10] Autenticación y autorización basadas SOLO en la sesión del servidor.
def login_requerido(f):
    @wraps(f)
    def envoltura(*args, **kwargs):
        if "id" not in session:
            return redirect("/login")
        return f(*args, **kwargs)
    return envoltura


def admin_requerido(f):
    @wraps(f)
    def envoltura(*args, **kwargs):
        if "id" not in session:
            return redirect("/login")
        if session.get("rol") != "admin":
            evento_seguridad("acceso_denegado", "intento de acceso a función de administrador")
            abort(403)
        return f(*args, **kwargs)
    return envoltura


# [FIX-11] Límite de intentos de login por IP (anti fuerza bruta).
MAX_INTENTOS = 5
VENTANA_SEG = 300
_intentos = defaultdict(deque)
_intentos_lock = Lock()


def bloqueado_por_intentos(ip):
    ahora = time.monotonic()
    with _intentos_lock:
        cola = _intentos[ip]
        while cola and ahora - cola[0] > VENTANA_SEG:
            cola.popleft()
        return len(cola) >= MAX_INTENTOS


def registrar_fallo(ip):
    with _intentos_lock:
        _intentos[ip].append(time.monotonic())


# ---------------------------------------------------------------------------
# Plantillas
# ---------------------------------------------------------------------------
BASE = """
<!doctype html><html lang="es"><head><meta charset="utf-8"><title>TiendaSegura</title></head>
<body>
<h1>TiendaSegura</h1>
<nav><a href="/">Inicio</a> | <a href="/buscar">Buscar</a> | <a href="/comentarios">Comentarios</a> |
<a href="/diagnostico">Diagnóstico</a> | <a href="/preferencias">Preferencias</a> |
<a href="/vista-previa">Vista previa</a> | <a href="/login">Login</a> | <a href="/logout">Salir</a></nav>
<hr>
{{ contenido | safe }}
</body></html>
"""


def pagina(html):
    # [FIX-12] "contenido" se marca como seguro SOLO porque todo dato de usuario
    # se escapa con escape() antes de insertarse en el HTML (ver cada ruta).
    return render_template_string(BASE, contenido=html)


# ---------------------------------------------------------------------------
# Rutas
# ---------------------------------------------------------------------------
@app.route("/")
def inicio():
    usuario = escape(session.get("usuario", "visitante"))
    return pagina(f"<p>Bienvenido, {usuario}.</p><p>Tu tienda de calzado favorita.</p>")


@app.route("/health")
def health():
    return {"status": "ok"}


# Hash ficticio para que el tiempo de respuesta no revele si el usuario existe.
_HASH_FICTICIO = generate_password_hash(secrets.token_urlsafe(16))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return pagina(
            f"""<form method="post">{csrf_field()}
            Usuario: <input name="usuario" maxlength="50" autocomplete="username"><br>
            Contraseña: <input name="password" type="password" maxlength="128" autocomplete="current-password"><br>
            <button>Ingresar</button></form>"""
        )

    ip = request.remote_addr or "desconocida"
    if bloqueado_por_intentos(ip):
        evento_seguridad("fuerza_bruta", "IP bloqueada temporalmente por exceso de intentos")
        return pagina("<p>Demasiados intentos fallidos. Intenta nuevamente en unos minutos.</p>"), 429

    usuario = request.form.get("usuario", "")[:50]
    password = request.form.get("password", "")[:128]
    # [FIX-05] Se registra el intento SIN la contraseña.
    log.info("Intento de login usuario=%s ip=%s", _limpiar(usuario), ip)

    # [FIX-13] Consulta parametrizada: elimina la inyección SQL del login.
    fila = get_db().execute("SELECT * FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()
    hash_guardado = fila["password"] if fila else _HASH_FICTICIO

    if check_password_hash(hash_guardado, password) and fila:
        LOGIN_OK.inc()
        # Se limpia la sesión anterior (previene fijación de sesión).
        session.clear()
        session.permanent = True
        session["usuario"] = fila["usuario"]
        session["id"] = fila["id"]
        session["rol"] = fila["rol"]
        # [FIX-02] Se elimina la cookie "recordar_usuario" (sin firma ni HttpOnly).
        return redirect(f"/perfil/{fila['id']}")

    LOGIN_FAIL.inc()
    registrar_fallo(ip)
    # [FIX-12] Mensaje genérico: no refleja la entrada (XSS) ni revela qué campo falló.
    return pagina("<p>Usuario o contraseña incorrectos.</p>"), 401


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/perfil/<int:user_id>")
@login_requerido
def perfil(user_id):
    # [FIX-14] Control de acceso a nivel de objeto (IDOR): solo el dueño o un admin.
    if session.get("id") != user_id and session.get("rol") != "admin":
        evento_seguridad("idor", f"perfil solicitado={user_id}")
        abort(403)
    fila = get_db().execute("SELECT * FROM usuarios WHERE id = ?", (user_id,)).fetchone()
    if not fila:
        return pagina("<p>No existe.</p>"), 404
    rut = str(fila["rut"])
    rut_enmascarado = "**." + rut[-5:] if len(rut) > 5 else "****"
    return pagina(
        f"<h2>Perfil de {escape(fila['usuario'])}</h2>"
        f"<p>Email: {escape(fila['email'])}</p><p>RUT: {escape(rut_enmascarado)}</p>"
        f"<p>Tarjeta: **** **** **** {escape(fila['tarjeta'])}</p><p>Rol: {escape(fila['rol'])}</p>"
        f"<p><a href='/factura?archivo=factura_{int(fila['id'])}.txt'>Ver factura</a></p>"
    )


@app.route("/buscar")
def buscar():
    q = request.args.get("q", "")[:100]
    # [FIX-13] Consulta parametrizada en la búsqueda.
    filas = get_db().execute(
        "SELECT nombre, precio FROM productos WHERE nombre LIKE ?", (f"%{q}%",)
    ).fetchall()
    items = "".join(f"<li>{escape(f['nombre'])} - ${int(f['precio'])}</li>" for f in filas)
    # [FIX-12] Salida escapada: elimina el XSS reflejado.
    q_seguro = escape(q)
    return pagina(
        f"""<form><input name="q" value="{q_seguro}" maxlength="100"><button>Buscar</button></form>
        <p>Resultados para: {q_seguro}</p><ul>{items}</ul>"""
    )


@app.route("/comentarios", methods=["GET", "POST"])
def comentarios():
    db = get_db()
    if request.method == "POST":
        autor = request.form.get("autor", "").strip()[:50] or "anónimo"
        texto = request.form.get("texto", "").strip()[:500]
        if texto:
            db.execute("INSERT INTO comentarios (autor, texto) VALUES (?, ?)", (autor, texto))
            db.commit()
    filas = db.execute("SELECT autor, texto FROM comentarios").fetchall()
    # [FIX-12] Salida escapada: elimina el XSS almacenado.
    lista = "".join(f"<li><b>{escape(f['autor'])}</b>: {escape(f['texto'])}</li>" for f in filas)
    return pagina(
        f"""<form method="post">{csrf_field()}Nombre: <input name="autor" maxlength="50"><br>
        Comentario: <textarea name="texto" maxlength="500"></textarea><br><button>Publicar</button></form>
        <ul>{lista}</ul>"""
    )


# Nombre de host (RFC 1123) o IP; no puede empezar con "-" (evita inyectar opciones).
HOST_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def host_valido(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(HOST_RE.fullmatch(host))


@app.route("/diagnostico")
@admin_requerido
def diagnostico():
    host = request.args.get("host", "").strip()
    if not host:
        return pagina('<form>Host a verificar: <input name="host" maxlength="253"><button>Ping</button></form>')
    # [FIX-15] Validación estricta de la entrada + subprocess SIN shell y con lista
    # de argumentos: elimina la inyección de comandos del sistema operativo.
    if not host_valido(host):
        evento_seguridad("inyeccion_comandos", f"host rechazado={host}")
        abort(400)
    opcion = "-n" if os.name == "nt" else "-c"
    try:
        resultado = subprocess.run(  # nosec B603 B607 - argumentos fijos, host validado, sin shell
            ["ping", opcion, "1", host], capture_output=True, timeout=10, check=False
        )
        salida = (resultado.stdout + resultado.stderr).decode(errors="ignore")
    except (subprocess.TimeoutExpired, FileNotFoundError):
        salida = "No fue posible ejecutar el diagnóstico."
    return pagina(f"<pre>{escape(salida)}</pre>")


FACTURA_RE = re.compile(r"^factura_(\d{1,6})\.txt$")


@app.route("/factura")
@login_requerido
def factura():
    archivo = request.args.get("archivo", "")
    # [FIX-16] Lista blanca del nombre de archivo + safe_join + verificación de
    # ruta real: elimina el path traversal. Además solo se ve la factura propia.
    m = FACTURA_RE.fullmatch(archivo)
    if not m:
        evento_seguridad("path_traversal", f"archivo rechazado={archivo}")
        abort(400)
    if int(m.group(1)) != session.get("id") and session.get("rol") != "admin":
        evento_seguridad("idor", f"factura ajena={archivo}")
        abort(403)
    ruta = safe_join(FACTURAS_DIR, archivo)
    base = os.path.realpath(FACTURAS_DIR)
    if ruta is None or os.path.commonpath([base, os.path.realpath(ruta)]) != base or not os.path.isfile(ruta):
        abort(404)
    with open(ruta, encoding="utf-8") as f:
        return pagina(f"<pre>{escape(f.read())}</pre>")


PREFERENCIAS_VALIDAS = {"tema": {"claro", "oscuro"}, "idioma": {"es", "en"}}


@app.route("/preferencias", methods=["GET", "POST"])
def preferencias():
    if request.method == "POST":
        datos = request.form.get("datos", "")[:1000]
        # [FIX-17] JSON + validación por lista blanca en lugar de pickle:
        # elimina la deserialización insegura (ejecución remota de código).
        try:
            prefs = json.loads(datos)
        except ValueError:
            evento_seguridad("deserializacion", "formato de preferencias inválido")
            abort(400)
        if not isinstance(prefs, dict) or any(
            k not in PREFERENCIAS_VALIDAS or v not in PREFERENCIAS_VALIDAS[k] for k, v in prefs.items()
        ):
            evento_seguridad("deserializacion", "preferencias fuera de la lista blanca")
            abort(400)
        session["prefs"] = prefs
        return pagina(f"<p>Preferencias importadas: {escape(json.dumps(prefs, ensure_ascii=False))}</p>")
    ejemplo = escape(json.dumps({"tema": "oscuro", "idioma": "es"}))
    return pagina(
        f"""<form method="post">{csrf_field()}Pega tus preferencias exportadas (JSON):<br>
        <textarea name="datos" cols="60">{ejemplo}</textarea><br><button>Importar</button></form>"""
    )


def url_permitida(url):
    """[FIX-18] Defensa SSRF: solo HTTPS, solo hosts de la lista blanca y nunca
    direcciones internas (loopback, privadas, link-local como 169.254.169.254)."""
    try:
        p = urlparse(url)
    except ValueError:
        return False
    if p.scheme != "https" or not p.hostname or p.username or p.password:
        return False
    if p.port not in (None, 443):
        return False
    host = p.hostname.lower()
    if host not in ALLOWED_IMAGE_HOSTS:
        return False
    try:
        direcciones = {info[4][0] for info in socket.getaddrinfo(host, 443)}
    except socket.gaierror:
        return False
    for d in direcciones:
        ip = ipaddress.ip_address(d)
        if not ip.is_global or ip.is_multicast:
            return False
    return True


@app.route("/vista-previa")
@login_requerido
def vista_previa():
    url = request.args.get("url", "").strip()[:500]
    if not url:
        return pagina('<form>URL de imagen del producto: <input name="url" maxlength="500"><button>Ver</button></form>')
    if not url_permitida(url):
        evento_seguridad("ssrf", f"url rechazada={url}")
        abort(400)
    try:
        r = requests.get(url, timeout=5, allow_redirects=False, stream=True)
    except requests.RequestException:
        return pagina("<p>No fue posible obtener la imagen.</p>"), 502
    tipo = r.headers.get("Content-Type", "")
    r.close()
    if not tipo.startswith("image/"):
        return pagina("<p>La URL no corresponde a una imagen.</p>"), 400
    # Nunca se devuelve el cuerpo de la respuesta remota al usuario.
    return pagina(f"<p>Imagen disponible (código {int(r.status_code)}, tipo {escape(tipo)}).</p>")


@app.route("/admin/usuarios")
@admin_requerido
def admin_usuarios():
    # [FIX-10] Se elimina el bypass "?rol=admin" y no se muestran hashes de contraseña.
    filas = get_db().execute("SELECT id, usuario, email, rol FROM usuarios").fetchall()
    lista = "".join(
        f"<li>{int(f['id'])} - {escape(f['usuario'])} - {escape(f['email'])} - {escape(f['rol'])}</li>" for f in filas
    )
    return pagina(f"<h2>Usuarios</h2><ul>{lista}</ul>")


@app.route("/api/pagos/config")
@admin_requerido
def config_pagos():
    # [FIX-19] Nunca se expone la API key: solo se informa si está configurada.
    return {"ambiente": "produccion", "api_key_configurada": bool(API_KEY_PAGOS)}


# [FIX-03] Páginas de error genéricas: sin trazas ni detalles internos.
@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(405)
@app.errorhandler(413)
@app.errorhandler(500)
def error_generico(e):
    codigo = getattr(e, "code", 500) or 500
    return pagina(f"<p>Error {int(codigo)}: solicitud no válida o no permitida.</p>"), codigo


if __name__ == "__main__":
    init_db()
    # [FIX-03] debug=False. Por defecto escucha solo en localhost; en Docker se usa
    # gunicorn (ver Dockerfile y wsgi.py) y se define APP_HOST si hace falta.
    app.run(
        host=os.environ.get("APP_HOST", "127.0.0.1"),
        port=int(os.environ.get("APP_PORT", "5000")),
        debug=False,
    )
