# TiendaSegura – Pipeline DevSecOps (Jenkins + Docker)

Proyecto de la Evaluación Parcial 3 de OCY1102. Contiene la app corregida, el pipeline de Jenkins con revisiones de seguridad automatizadas, el despliegue con Docker Compose, la monitorización con Prometheus + Grafana y la gestión de dependencias con Dependabot.

## Estructura

| Archivo / carpeta | Para qué sirve |
| --- | --- |
| `app.py` | App corregida (cada corrección marcada con `[FIX-XX]`). |
| `wsgi.py` | Punto de entrada para gunicorn dentro de Docker. |
| `requirements.txt` | Dependencias de la app, actualizadas y sin CVE conocidos. |
| `requirements-prod.txt` | Servidor de producción (gunicorn). |
| `requirements-dev.txt` | Herramientas del pipeline: Bandit, pip-audit, pytest. |
| `tests/test_seguridad.py` | 21 pruebas que reproducen cada ataque y verifican que está bloqueado. |
| `Jenkinsfile` | Pipeline: construcción, SAST, SCA, secretos, pruebas, imagen, Trivy, despliegue, ZAP y trazabilidad. |
| `Dockerfile`, `.dockerignore` | Imagen endurecida (usuario sin privilegios, healthcheck, gunicorn). |
| `docker-compose.yml` | "Producción" local: app + Prometheus + Grafana. |
| `monitoring/` | Configuración de Prometheus, reglas de alerta y dashboard de Grafana. |
| `.github/dependabot.yml` | Actualizaciones automáticas de pip y Docker. |
| `.gitleaks.toml` | Configuración del escáner de secretos. |
| `scripts/zap_gate.py` | Quality gate que falla si ZAP encuentra riesgos ALTOS. |
| `scripts/trazabilidad.py` | Registro de auditoría: build ↔ commit ↔ imagen ↔ hash de cada reporte. |
| `scripts/simular_ataques.py` | Tráfico de ataque controlado para generar incidentes en Grafana. |
| `.env.example` | Plantilla de variables secretas (copiar como `.env`, nunca subirla). |

## Orden recomendado (para obtener los pantallazos del "antes" y el "después")

**1. Repositorio en GitHub con la versión vulnerable.** Crea un repositorio, sube TODO este proyecto pero con el `app.py` y el `requirements.txt` ORIGINALES (están en la carpeta `evidencia_antes/` del zip, renómbralos). Haz commit: `v1.0 - versión original vulnerable`.

**2. Credenciales en Jenkins.** En *Administrar Jenkins → Credentials → (global) → Add Credentials* crea tres de tipo **Secret text**: `tiendasegura-secret-key`, `tiendasegura-admin-password` y `tiendasegura-grafana-password`. Así ningún secreto queda en el código.

**3. Job en Jenkins.** Crea un *Multibranch Pipeline* (o un *Pipeline* con "Pipeline script from SCM") apuntando a tu repositorio. El multibranch es mejor porque construye también las ramas de Dependabot.

**4. Primer build (vulnerable).** Ejecuta *Build with Parameters* con `FALLAR_POR_SEGURIDAD = false` y `ZAP_MODO = full`. El build termina UNSTABLE: Bandit, pip-audit, Gitleaks, pytest y ZAP reportan hallazgos. Guarda `zap_report.html` de los artefactos: es el reporte del código vulnerable.

**5. Dependabot.** En GitHub: *Settings → Code security* → activa *Dependency graph*, *Dependabot alerts* y *Dependabot security updates*. El archivo `.github/dependabot.yml` ya está en el repo, así que en minutos aparecen Pull Requests. Cada PR dispara Jenkins; mergea solo los que dejan la etapa pip-audit en verde.

**6. Corrección del código.** Reemplaza `app.py` por el corregido y haz commit: `v1.1 - corrección de vulnerabilidades`. Muestra el `git diff` como evidencia del antes y el después.

**7. Build final.** Ejecuta con `FALLAR_POR_SEGURIDAD = true`. Todas las etapas quedan en verde y ZAP ya no reporta riesgos altos.

**8. Monitorización.** Abre Grafana en http://localhost:3000 (usuario `admin`, la clave de la credencial) → carpeta *TiendaSegura* → dashboard *Seguridad en Producción*. Ejecuta `python scripts/simular_ataques.py` y observa los incidentes en el dashboard y en http://localhost:9090/alerts. Después de la simulación tu IP queda bloqueada 5 minutos en `/login` (es el control anti fuerza bruta).

## Ejecutar sin Jenkins (prueba rápida)

```bash
cp .env.example .env          # edita los valores
docker build -t tiendasegura:latest .
docker compose up -d
```

App: http://localhost:5000 · Prometheus: http://localhost:9090 · Grafana: http://localhost:3000

## Notas importantes

- **Jenkins en Windows:** el Jenkinsfile detecta el sistema y usa `bat` automáticamente.
- **Jenkins dentro de Docker:** necesita acceso al Docker del equipo y que el workspace exista con la misma ruta en el host (si no, los volúmenes de ZAP, Trivy y Grafana no se montan). Lo más simple es instalar Jenkins directamente en tu equipo.
- **ZAP** se conecta a la red `tiendasegura_net` y ataca a `http://tiendasegura:5000`, así que no necesitas `host.docker.internal`.
- **Limitación del escaneo:** ZAP escanea sin autenticarse, por lo que las rutas que piden login se cubren con las pruebas de `tests/test_seguridad.py`.
- **Las pruebas sobre la versión vulnerable ejecutan los ataques de verdad** (por ejemplo `id` o `whoami` en `/diagnostico`). Son inofensivos, pero hazlo solo en tu equipo.
