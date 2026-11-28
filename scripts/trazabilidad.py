"""Genera el registro de trazabilidad del build (evidencia para auditoría).
Relaciona: build de Jenkins -> commit -> imagen Docker -> reportes de seguridad (con hash SHA-256)."""
import datetime
import hashlib
import json
import os
import pathlib
import subprocess  # nosec B404 - comandos fijos de git


def git(*args):
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True, check=False).stdout.strip()  # nosec B603 B607
    except FileNotFoundError:
        return ""


def sha256(ruta):
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(65536), b""):
            h.update(bloque)
    return h.hexdigest()


reportes = pathlib.Path("reports")
registro = {
    "fecha_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
    "jenkins": {
        "job": os.environ.get("JOB_NAME"),
        "build": os.environ.get("BUILD_NUMBER"),
        "url": os.environ.get("BUILD_URL"),
        "rama": os.environ.get("BRANCH_NAME") or os.environ.get("GIT_BRANCH"),
        "resultado_parcial": os.environ.get("RESULTADO_PARCIAL", "en curso"),
    },
    "git": {
        "commit": git("rev-parse", "HEAD"),
        "autor": git("log", "-1", "--pretty=%an <%ae>"),
        "mensaje": git("log", "-1", "--pretty=%s"),
        "fecha": git("log", "-1", "--pretty=%cI"),
    },
    "artefacto": {"imagen": f"tiendasegura:{os.environ.get('IMAGE_TAG', 'latest')}"},
    "dependencias_sha256": {p: sha256(p) for p in ("requirements.txt", "requirements-prod.txt") if os.path.exists(p)},
    "codigo_sha256": {p: sha256(p) for p in ("app.py", "Dockerfile", "Jenkinsfile") if os.path.exists(p)},
    "reportes": {str(p): sha256(p) for p in sorted(reportes.glob("*")) if p.is_file() and p.name != "trazabilidad.json"},
}
reportes.mkdir(exist_ok=True)
with open(reportes / "trazabilidad.json", "w", encoding="utf-8") as f:
    json.dump(registro, f, indent=2, ensure_ascii=False)
print(json.dumps(registro, indent=2, ensure_ascii=False))
