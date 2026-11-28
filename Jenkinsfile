// =============================================================================
// TiendaSegura - Pipeline CI/CD DevSecOps (Jenkins + Docker)
// OCY1102 Ciberseguridad en Desarrollo - Evaluación Parcial 3
//
// Etapas:  Checkout -> Construcción -> SAST (Bandit) -> SCA (pip-audit)
//          -> Secretos (Gitleaks) -> Pruebas de seguridad (pytest)
//          -> Imagen Docker -> Escaneo de imagen (Trivy) -> Despliegue (Compose)
//          -> DAST (OWASP ZAP) -> Trazabilidad
//
// Funciona en Jenkins sobre Linux/Mac (sh) y Windows (bat). Requiere Docker y
// Docker Compose accesibles para Jenkins y tres credenciales "Secret text":
//   tiendasegura-secret-key, tiendasegura-admin-password, tiendasegura-grafana-password
// =============================================================================

// --- Utilidades multiplataforma ----------------------------------------------
def ejecutarCmd(String cmd) {
    if (isUnix()) { sh cmd } else { bat cmd }
}

def estadoCmd(String cmd) {
    return isUnix() ? sh(script: cmd, returnStatus: true) : bat(script: cmd, returnStatus: true)
}

def out(String cmd) {
    return (isUnix() ? sh(script: cmd, returnStdout: true) : bat(script: "@${cmd}", returnStdout: true)).trim()
}

// Quality gate de seguridad: si FALLAR_POR_SEGURIDAD está activo, un hallazgo
// bloqueante detiene el pipeline; si no, el build queda UNSTABLE y continúa
// (útil para escanear la versión vulnerable y documentar los hallazgos).
def gate(String nombre, String cmd, boolean bloqueante = true) {
    def rc = estadoCmd(cmd)
    if (rc != 0) {
        def msg = "Quality gate '${nombre}' con hallazgos de seguridad (código ${rc})"
        if (bloqueante && params.FALLAR_POR_SEGURIDAD) { error(msg) } else { unstable(msg) }
    } else {
        echo "Quality gate '${nombre}': OK"
    }
}

pipeline {
    agent any

    options {
        timestamps()
        disableConcurrentBuilds()
        buildDiscarder(logRotator(numToKeepStr: '30', artifactNumToKeepStr: '30'))
        timeout(time: 90, unit: 'MINUTES')
    }

    parameters {
        booleanParam(name: 'FALLAR_POR_SEGURIDAD', defaultValue: true,
            description: 'Activo: un hallazgo de seguridad ALTO detiene el pipeline. Desactívalo para escanear la versión vulnerable completa.')
        choice(name: 'ZAP_MODO', choices: ['baseline', 'full'],
            description: 'baseline = escaneo pasivo rápido (~2 min). full = escaneo activo con ataques (más lento, más hallazgos).')
    }

    environment {
        IMAGE_NAME   = 'tiendasegura'
        IMAGE_TAG    = "${env.BUILD_NUMBER}"
        ZAP_TARGET   = 'http://tiendasegura:5000'
        ZAP_IMAGE    = 'ghcr.io/zaproxy/zaproxy:stable'
        TRIVY_IMAGE  = 'aquasec/trivy:0.56.2'
        GITLEAKS_IMG = 'zricethezav/gitleaks:v8.18.4'
    }

    stages {

        stage('Checkout y trazabilidad') {
            steps {
                checkout scm
                script {
                    env.PY_BASE = isUnix() ? 'python3' : 'python'
                    env.VENV_PY = isUnix() ? 'venv/bin/python' : 'venv\\Scripts\\python.exe'
                    env.DOCKER_SOCK = isUnix() ? '/var/run/docker.sock' : '//var/run/docker.sock'
                    env.GIT_COMMIT_CORTO = out('git rev-parse --short HEAD')
                    currentBuild.description = "commit ${env.GIT_COMMIT_CORTO} | imagen ${env.IMAGE_NAME}:${env.IMAGE_TAG}"
                    dir('reports') { writeFile file: 'LEEME.txt', text: "Reportes del build ${env.BUILD_NUMBER} (commit ${env.GIT_COMMIT_CORTO})\n" }
                    // Los contenedores de ZAP/Gitleaks/Trivy escriben aquí con su propio usuario
                    if (isUnix()) { sh 'chmod 777 reports' }
                }
                ejecutarCmd('git log -1 --pretty=fuller')
            }
        }

        stage('Construcción: entorno y dependencias') {
            steps {
                ejecutarCmd("${env.PY_BASE} -m venv venv")
                ejecutarCmd("${env.VENV_PY} -m pip install --upgrade pip")
                ejecutarCmd("${env.VENV_PY} -m pip install -r requirements.txt -r requirements-prod.txt -r requirements-dev.txt")
                ejecutarCmd("${env.VENV_PY} -m py_compile app.py wsgi.py")
                ejecutarCmd("${env.VENV_PY} -m pip freeze > reports/dependencias_instaladas.txt")
            }
        }

        stage('Seguridad: SAST (Bandit)') {
            steps {
                // Reportes completos (no cortan el pipeline)
                estadoCmd("${env.VENV_PY} -m bandit app.py wsgi.py -f html -o reports/bandit.html")
                estadoCmd("${env.VENV_PY} -m bandit app.py wsgi.py -f json -o reports/bandit.json")
                // Gate: hallazgos de severidad MEDIA o ALTA bloquean
                gate('SAST Bandit', "${env.VENV_PY} -m bandit app.py wsgi.py -ll")
            }
        }

        stage('Seguridad: SCA dependencias (pip-audit)') {
            steps {
                estadoCmd("${env.VENV_PY} -m pip_audit -r requirements.txt -r requirements-prod.txt -f json -o reports/pip-audit.json")
                estadoCmd("${env.VENV_PY} -m pip_audit -r requirements.txt -r requirements-prod.txt -f markdown -o reports/pip-audit.md")
                // Gate: cualquier vulnerabilidad conocida (CVE/PYSEC) en dependencias bloquea
                gate('SCA pip-audit', "${env.VENV_PY} -m pip_audit -r requirements.txt -r requirements-prod.txt --desc on")
            }
        }

        stage('Seguridad: secretos en el código (Gitleaks)') {
            steps {
                gate('Secretos Gitleaks',
                    "docker run --rm -v \"${env.WORKSPACE}:/repo\" ${env.GITLEAKS_IMG} detect --source /repo --no-git " +
                    "--config /repo/.gitleaks.toml " +
                    "--redact --report-format json --report-path /repo/reports/gitleaks.json")
            }
        }

        stage('Pruebas: unitarias y de seguridad (pytest)') {
            steps {
                gate('Pruebas de seguridad', "${env.VENV_PY} -m pytest tests -v --junitxml=reports/pytest.xml")
            }
            post {
                always { junit allowEmptyResults: true, testResults: 'reports/pytest.xml' }
            }
        }

        stage('Construcción: imagen Docker') {
            steps {
                ejecutarCmd("docker build --pull -t ${env.IMAGE_NAME}:${env.IMAGE_TAG} -t ${env.IMAGE_NAME}:latest " +
                    "--label org.opencontainers.image.revision=${env.GIT_COMMIT_CORTO} " +
                    "--label jenkins.build=${env.BUILD_NUMBER} .")
                script {
                    env.IMAGE_ID = out("docker image inspect --format \"{{.Id}}\" ${env.IMAGE_NAME}:${env.IMAGE_TAG}")
                    echo "Imagen construida: ${env.IMAGE_NAME}:${env.IMAGE_TAG} (${env.IMAGE_ID})"
                }
            }
        }

        stage('Seguridad: escaneo de imagen (Trivy)') {
            steps {
                estadoCmd("docker run --rm -v ${env.DOCKER_SOCK}:/var/run/docker.sock -v \"${env.WORKSPACE}/reports:/out\" " +
                       "${env.TRIVY_IMAGE} image --format table -o /out/trivy.txt ${env.IMAGE_NAME}:${env.IMAGE_TAG}")
                // No bloqueante: CVEs del sistema base se revisan y se corrigen con Dependabot (ecosistema docker)
                gate('Imagen Trivy',
                    "docker run --rm -v ${env.DOCKER_SOCK}:/var/run/docker.sock ${env.TRIVY_IMAGE} image " +
                    "--severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 ${env.IMAGE_NAME}:${env.IMAGE_TAG}", false)
            }
        }

        stage('Despliegue: producción (Docker Compose)') {
            environment {
                SECRET_KEY             = credentials('tiendasegura-secret-key')
                ADMIN_PASSWORD         = credentials('tiendasegura-admin-password')
                GRAFANA_ADMIN_PASSWORD = credentials('tiendasegura-grafana-password')
            }
            steps {
                ejecutarCmd('docker compose up -d --no-build --remove-orphans')
                script {
                    def salud = ''
                    for (int i = 0; i < 30; i++) {
                        salud = out('docker inspect --format "{{.State.Health.Status}}" tiendasegura')
                        if (salud == 'healthy') { break }
                        sleep 3
                    }
                    if (salud != 'healthy') { error("La app no quedó saludable tras el despliegue (estado: ${salud})") }
                    echo "Despliegue OK: tiendasegura (${env.IMAGE_NAME}:${env.IMAGE_TAG}) saludable"
                }
                ejecutarCmd('docker compose ps')
            }
        }

        stage('Seguridad: DAST (OWASP ZAP)') {
            steps {
                script {
                    def zapScript = params.ZAP_MODO == 'full' ? 'zap-full-scan.py -m 3' : 'zap-baseline.py'
                    // ZAP se conecta a la red de Docker Compose y ataca al contenedor por su nombre
                    estadoCmd("docker run --rm --network tiendasegura_net -v \"${env.WORKSPACE}/reports:/zap/wrk:rw\" " +
                           "${env.ZAP_IMAGE} ${zapScript} -t ${env.ZAP_TARGET} -r zap_report.html -J zap_report.json -I")
                }
                // Gate: alertas de riesgo ALTO bloquean (se permite hasta riesgo Medio = 2)
                gate('DAST OWASP ZAP', "${env.VENV_PY} scripts/zap_gate.py reports/zap_report.json 2")
            }
        }
    }

    post {
        always {
            script {
                withEnv(["RESULTADO_PARCIAL=${currentBuild.currentResult}"]) {
                    estadoCmd("${env.VENV_PY} scripts/trazabilidad.py")
                }
            }
            archiveArtifacts artifacts: 'reports/**', allowEmptyArchive: true, fingerprint: true
            script {
                try {
                    publishHTML(target: [reportDir: 'reports', reportFiles: 'zap_report.html,bandit.html',
                                         reportName: 'Reportes de Seguridad', keepAll: true,
                                         alwaysLinkToLastBuild: true, allowMissing: true])
                } catch (Throwable t) {
                    echo "Plugin HTML Publisher no disponible; los reportes quedan en 'Artefactos'."
                }
            }
        }
        success  { echo 'Pipeline OK: todas las revisiones de seguridad aprobadas.' }
        unstable { echo 'Pipeline UNSTABLE: hay hallazgos de seguridad. Revisa los reportes archivados.' }
        failure  { echo 'Pipeline FALLIDO: un quality gate de seguridad o una etapa bloqueó el despliegue.' }
    }
}
