# Instrucciones para Claude Code – Evaluación Parcial 3 (OCY1102)

Eres mi asistente para ejecutar de forma automatizada, desde CMD en **Windows 10**, todo el proceso de la evaluación: pipeline CI/CD con Jenkins + Docker, pruebas de seguridad, Dependabot y monitorización con Grafana. Este repositorio ya contiene todo el código y la configuración. **No reescribas** `app.py`, `Jenkinsfile`, `Dockerfile`, `docker-compose.yml`, `monitoring/`, `tests/` ni `.github/dependabot.yml`; solo corrígelos si un error real lo exige, y explícame el cambio.

## Reglas

- Trabaja por fases. Al terminar cada fase, **detente** y dime: qué hiciste, qué salió bien o mal, y **qué pantallazos debo tomar** (con la URL o ventana exacta). Espera mi "sigue" antes de pasar a la siguiente.
- Usa comandos de **CMD** (o `powershell -NoProfile -Command "..."` cuando CMD no alcance). Explica en una línea cada comando antes de ejecutarlo.
- Si un comando falla, diagnostica y reintenta antes de preguntarme. Pregúntame solo si necesitas algo mío (iniciar sesión, aceptar términos, una decisión).
- Seguridad: nunca subas secretos al repositorio; los secretos viven en `C:\jenkins\secretos.txt` (fuera del repo). `scripts/simular_ataques.py` y ZAP solo se ejecutan contra mi `localhost`.
- Lleva un registro en `C:\jenkins\bitacora.txt` (fecha y hora, fase, acción, resultado, número de build). Lo necesito para el informe.

## Datos fijos

- Carpeta de Jenkins: `C:\jenkins` (JENKINS_HOME = `C:\jenkins\home`), puerto 8080.
- Java para Jenkins: **Java 21** de `C:\Program Files\Eclipse Adoptium\jdk-21*`. Tengo Java 23 en el PATH, pero Jenkins NO lo soporta: usa siempre la ruta completa de Java 21.
- Repositorio en GitHub: `tiendasegura-devsecops` (público, para que Jenkins lo clone sin credenciales y Dependabot funcione sin configuración extra).
- Las versiones originales (vulnerables) de `app.py` y `requirements.txt` están en `evidencia_antes/`.
- Carpeta de entregables: `C:\jenkins\entregables`.

## Fase 0 – Verificar requisitos

Comprueba: `python --version`, `git --version`, `docker --version`, `docker compose version`, `docker run --rm hello-world`, Java 21 en la ruta indicada, y `gh --version` (si falta, instálalo con `winget install GitHub.cli`). Si Docker no funciona, detente y dime qué falta (Docker Desktop requiere WSL 2, reinicio y aceptar sus términos; eso lo hago yo).

## Fase 1 – Repositorio con la versión vulnerable

1. Guarda una copia de la versión corregida FUERA del repo: `C:\jenkins\corregido\` (`app.py` y `requirements.txt` actuales).
2. Copia `evidencia_antes\app.py` y `evidencia_antes\requirements.txt` a la raíz del repo (reemplazando los corregidos).
3. `git init -b main`, configura `user.name` y `user.email` si faltan (pregúntame cuáles), y haz commit: `v1.0 - versión original vulnerable de TiendaSegura`.
4. Pídeme ejecutar `gh auth login` si no hay sesión. Luego: `gh repo create tiendasegura-devsecops --public --source . --push`.
5. Activa Dependabot por API: `gh api -X PUT repos/{owner}/tiendasegura-devsecops/vulnerability-alerts` y `gh api -X PUT repos/{owner}/tiendasegura-devsecops/automated-security-fixes`.

## Fase 2 – Jenkins automatizado (sin asistente de instalación)

1. Descarga `jenkins.war` (LTS: `https://get.jenkins.io/war-stable/latest/jenkins.war`) y la última versión de `jenkins-plugin-manager-*.jar` desde los releases de `jenkinsci/plugin-installation-manager-tool`.
2. Instala estos plugins en `C:\jenkins\home\plugins`: `workflow-aggregator`, `workflow-multibranch`, `pipeline-stage-view`, `git`, `credentials-binding`, `junit`, `htmlpublisher`, `timestamper`, `configuration-as-code`, `job-dsl`.
3. Genera 4 secretos aleatorios largos (PowerShell) y guárdalos en `C:\jenkins\secretos.txt`: contraseña del admin de Jenkins, `SECRET_KEY`, contraseña del admin de TiendaSegura y contraseña de Grafana.
4. Crea `C:\jenkins\casc.yaml` (Configuration as Code) con:
   - Usuario local `admin` con la contraseña de Jenkins, registro deshabilitado y `loggedInUsersCanDoAnything` (sin acceso anónimo).
   - Tres credenciales globales *Secret text*: `tiendasegura-secret-key`, `tiendasegura-admin-password`, `tiendasegura-grafana-password`.
   - Un job **Multibranch Pipeline** llamado `tiendasegura` (con `job-dsl` dentro de JCasC) con fuente Git = URL de mi repo, que descubra todas las ramas (incluidas las `dependabot/...`) y se escanee cada 2 minutos.
   - Los secretos se leen de variables de entorno, no se escriben en el YAML.
5. Crea `C:\jenkins\iniciar_jenkins.bat`, que define las variables de entorno (JENKINS_HOME, CASC_JENKINS_CONFIG y los secretos leídos de `secretos.txt`) y arranca Jenkins con Java 21 y `-Djenkins.install.runSetupWizard=false`. Arráncalo en una ventana aparte (`start "Jenkins" cmd /k C:\jenkins\iniciar_jenkins.bat`), con MI usuario de Windows (no como servicio), para que pueda usar Docker Desktop.
6. Espera a que http://localhost:8080 responda, verifica que el job exista y descarga `jenkins-cli.jar` desde `http://localhost:8080/jnlpJars/jenkins-cli.jar`.

## Fase 3 – Build de la versión vulnerable

- El primer build de `main` se dispara solo al escanear la rama. En ese primer build los parámetros aún no existen (se toman como vacíos: modo no bloqueante y ZAP baseline). Déjalo terminar.
- Lanza un segundo build con `jenkins-cli.jar -s http://localhost:8080 -auth admin:<clave> build tiendasegura/main -p FALLAR_POR_SEGURIDAD=false -p ZAP_MODO=full -s -v`. Debe terminar en UNSTABLE.
- Copia los artefactos (desde `C:\jenkins\home\jobs\...\builds\<n>\archive\reports` o desde el workspace) a `C:\jenkins\entregables\vulnerable\`, en especial `zap_report.html` (**entregable obligatorio**). Registra el número de build.
- Resume: hallazgos de Bandit, pip-audit, Gitleaks, pytest, Trivy y el resumen de `scripts/zap_gate.py`.

## Fase 4 – Código corregido

1. Copia `C:\jenkins\corregido\app.py` a la raíz del repo, **manteniendo todavía el `requirements.txt` original** (Dependabot lo actualizará en la fase 5).
2. Commit `v1.1 - corrección de vulnerabilidades (FIX-01 a FIX-20)`, push y build con `FALLAR_POR_SEGURIDAD=false` y `ZAP_MODO=full`. Lo esperado: pytest, Bandit y Gitleaks en verde; pip-audit con hallazgos (aún faltan las dependencias).
3. Muéstrame el `git diff` del commit para los pantallazos del "antes y después".

## Fase 5 – Dependabot

1. Lista los PR con `gh pr list`. Dependabot puede tardar desde minutos hasta horas en abrirlos; revisa cada 5 minutos durante un máximo de 30.
2. Por cada PR: espera el build de su rama `dependabot/...` en Jenkins. Haz `gh pr merge <n> --merge` solo si la etapa pip-audit no introduce vulnerabilidades y las pruebas pasan. Si dos PR chocan, resuelve el conflicto o pide a Dependabot `@dependabot rebase` con `gh pr comment`.
3. Si a los 30 minutos no hay PR, avísame. El plan B es copiar `C:\jenkins\corregido\requirements.txt` (versiones ya auditadas), hacer commit `deps: actualización de dependencias vulnerables` y dejarlo documentado.
4. Al final, `pip-audit -r requirements.txt` debe decir "No known vulnerabilities found".

## Fase 6 – Build final

Build de `main` con `FALLAR_POR_SEGURIDAD=true` y `ZAP_MODO=full`. Debe terminar en **SUCCESS**. Copia los artefactos a `C:\jenkins\entregables\corregido\` y registra el número de build.

## Fase 7 – Monitorización

1. Verifica `docker compose ps`, Prometheus (http://localhost:9090/targets → tiendasegura UP) y Grafana (http://localhost:3000, usuario `admin`, contraseña en `secretos.txt`). Ábrelos con `start <url>`.
2. Dime que abra el dashboard *TiendaSegura - Seguridad en Producción* y tome el pantallazo del estado normal.
3. Ejecuta `scripts\simular_ataques.py http://localhost:5000` con el Python del venv del repo (créalo si no existe). Anota la hora de inicio y de fin en la bitácora.
4. Dime cuándo tomar los pantallazos del dashboard y de http://localhost:9090/alerts con alertas en FIRING (las alertas tardan hasta 1 minuto).
5. Guarda la salida de `docker logs tiendasegura 2>&1 | findstr SECURITY_EVENT` en `C:\jenkins\entregables\security_events.txt`.

## Fase 8 – Resumen para el informe

Crea `C:\jenkins\entregables\datos_informe.txt` con todo lo que necesito para completar el informe: números de build (vulnerable, corregido y final), conteos por riesgo de ZAP antes y después (con el nombre de cada alerta), hallazgos de Gitleaks y Trivy antes y después, PR de Dependabot mergeados (número y versiones), horas de la simulación, alertas que pasaron a FIRING y tiempos, y cualquier diferencia respecto a lo esperado. Copia también a `entregables\` los tres archivos obligatorios: `app.py` (corregido), `Jenkinsfile` y `zap_report.html` (el de la versión vulnerable, más el de la corregida como `zap_report_corregido.html`).
