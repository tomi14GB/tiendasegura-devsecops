"""
Pruebas de regresión de seguridad de TiendaSegura.
Cada prueba reproduce el ataque contra la vulnerabilidad original y verifica que
la versión corregida lo bloquea. Se ejecutan en la etapa "Pruebas" de Jenkins.
"""
import base64
import os
import pickle
import re
import sys
import tempfile

import pytest

os.environ.setdefault("SECRET_KEY", "clave-solo-para-pruebas")  # gitleaks:allow (valor de prueba)
os.environ.setdefault("ADMIN_PASSWORD", "Admin-Pruebas-2026!")  # gitleaks:allow (valor de prueba)
os.environ.setdefault("PAGOS_API_KEY", "sk_test_no_debe_aparecer")  # gitleaks:allow (valor de prueba)
os.environ["DATA_DIR"] = tempfile.mkdtemp(prefix="tienda_test_")

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import app as tienda  # noqa: E402

ADMIN_PASS = os.environ["ADMIN_PASSWORD"]


@pytest.fixture()
def client():
    tienda.init_db()
    getattr(tienda, "_intentos", {}).clear()
    tienda.app.config["TESTING"] = True
    with tienda.app.test_client() as c:
        yield c


def token(c, ruta="/login"):
    html = c.get(ruta).get_data(as_text=True)
    m = re.search(r'name="_csrf" value="([^"]+)"', html)
    return m.group(1) if m else ""  # la versión vulnerable no tiene token CSRF


def login(c, usuario, password):
    return c.post("/login", data={"usuario": usuario, "password": password, "_csrf": token(c)})


# --- A03 Inyección -----------------------------------------------------------
def test_sqli_login_bypass_bloqueado(client):
    r = login(client, "admin' --", "x")
    assert r.status_code == 401


def test_sqli_busqueda_union_bloqueado(client):
    r = client.get("/buscar", query_string={"q": "' UNION SELECT usuario, password FROM usuarios --"})
    cuerpo = r.get_data(as_text=True)
    assert r.status_code == 200
    assert "scrypt" not in cuerpo and "pbkdf2" not in cuerpo and "jperez" not in cuerpo


def test_xss_reflejado_escapado(client):
    r = client.get("/buscar", query_string={"q": "<script>alert(1)</script>"})
    cuerpo = r.get_data(as_text=True)
    assert "<script>alert(1)</script>" not in cuerpo
    assert "&lt;script&gt;" in cuerpo


def test_xss_almacenado_escapado(client):
    client.post("/comentarios", data={"autor": "x", "texto": "<img src=x onerror=alert(1)>",
                                      "_csrf": token(client, "/comentarios")})
    cuerpo = client.get("/comentarios").get_data(as_text=True)
    assert "<img src=x" not in cuerpo


def test_inyeccion_comandos_bloqueada(client):
    login(client, "admin", ADMIN_PASS)
    for payload in ["127.0.0.1; id", "127.0.0.1 && whoami", "$(id)", "-f 127.0.0.1", "a|b"]:
        assert client.get("/diagnostico", query_string={"host": payload}).status_code == 400


# --- A01 Control de acceso ---------------------------------------------------
def test_idor_perfil_ajeno_denegado(client):
    login(client, "jperez", "123456")
    assert client.get("/perfil/2").status_code == 200
    assert client.get("/perfil/3").status_code == 403


def test_perfil_requiere_login(client):
    assert client.get("/perfil/1").status_code == 302


def test_path_traversal_bloqueado(client):
    login(client, "jperez", "123456")
    for payload in ["../../app.py", "..%2F..%2Fapp.py", "/etc/passwd", "factura_2.txt/../../tienda.db"]:
        assert client.get("/factura", query_string={"archivo": payload}).status_code == 400
    assert client.get("/factura", query_string={"archivo": "factura_3.txt"}).status_code == 403
    assert client.get("/factura", query_string={"archivo": "factura_2.txt"}).status_code == 200


def test_bypass_admin_por_parametro_bloqueado(client):
    login(client, "jperez", "123456")
    assert client.get("/admin/usuarios", query_string={"rol": "admin"}).status_code == 403


def test_admin_no_muestra_hashes(client):
    login(client, "admin", ADMIN_PASS)
    cuerpo = client.get("/admin/usuarios").get_data(as_text=True)
    assert "scrypt" not in cuerpo and "pbkdf2" not in cuerpo


# --- A08 Deserialización insegura --------------------------------------------
class Exploit:
    def __reduce__(self):
        return (os.system, ("echo pwned",))


def test_pickle_no_se_deserializa(client):
    payload = base64.b64encode(pickle.dumps(Exploit())).decode()
    r = client.post("/preferencias", data={"datos": payload, "_csrf": token(client, "/preferencias")})
    assert r.status_code == 400


def test_preferencias_json_valido(client):
    r = client.post("/preferencias", data={"datos": '{"tema": "claro"}', "_csrf": token(client, "/preferencias")})
    assert r.status_code == 200


# --- A10 SSRF ----------------------------------------------------------------
def test_ssrf_bloqueado(client):
    login(client, "jperez", "123456")
    for url in ["http://169.254.169.254/latest/meta-data/", "http://localhost:5000/metrics",
                "file:///etc/passwd", "https://127.0.0.1/", "https://evil.example.com/x.png"]:
        assert client.get("/vista-previa", query_string={"url": url}).status_code == 400


# --- A02 / A05 / A07 Secretos, configuración y autenticación ------------------
def test_api_key_no_expuesta(client):
    assert client.get("/api/pagos/config").status_code == 302
    login(client, "admin", ADMIN_PASS)
    assert "sk_test_no_debe_aparecer" not in client.get("/api/pagos/config").get_data(as_text=True)


def test_contrasenas_sin_md5():
    tienda.init_db()
    import sqlite3
    conn = sqlite3.connect(tienda.DB_PATH)
    hashes = [r[0] for r in conn.execute("SELECT password FROM usuarios")]
    conn.close()
    assert all(not re.fullmatch(r"[0-9a-f]{32}", h) for h in hashes)


def test_tarjeta_no_se_almacena_completa(client):
    login(client, "jperez", "123456")
    assert "5500000000000004" not in client.get("/perfil/2").get_data(as_text=True)


def test_csrf_obligatorio(client):
    assert client.post("/comentarios", data={"autor": "x", "texto": "y"}).status_code == 400


def test_fuerza_bruta_limitada(client):
    for _ in range(getattr(tienda, "MAX_INTENTOS", 5)):
        assert login(client, "jperez", "malaclave").status_code == 401
    assert login(client, "jperez", "123456").status_code == 429


def test_debug_desactivado():
    assert tienda.app.debug is False


def test_cabeceras_y_cookie_segura(client):
    r = login(client, "jperez", "123456")
    for h in ["Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options"]:
        assert h in r.headers
    cookie = r.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie
    assert "recordar_usuario" not in cookie


def test_metricas_disponibles(client):
    r = client.get("/metrics")
    assert r.status_code == 200
    assert b"tiendasegura_eventos_seguridad_total" in r.data
