"""Quality gate de OWASP ZAP: resume el reporte JSON y falla si hay riesgos altos.
Uso: python scripts/zap_gate.py reports/zap_report.json [riesgo_maximo_permitido]
     riesgo: 0=Informativo 1=Bajo 2=Medio 3=Alto (por defecto se permite hasta 2)."""
import json
import sys
from collections import Counter

NOMBRES = {"0": "Informativo", "1": "Bajo", "2": "Medio", "3": "Alto"}
ruta = sys.argv[1]
maximo = int(sys.argv[2]) if len(sys.argv) > 2 else 2

with open(ruta, encoding="utf-8") as f:
    datos = json.load(f)

conteo = Counter()
print(f"{'Riesgo':<12} {'Instancias':>10}  Alerta")
for sitio in datos.get("site", []):
    for alerta in sitio.get("alerts", []):
        riesgo = str(alerta.get("riskcode", "0"))
        conteo[riesgo] += 1
        print(f"{NOMBRES.get(riesgo, riesgo):<12} {alerta.get('count', '?'):>10}  "
              f"{alerta.get('name')} (CWE-{alerta.get('cweid', '?')})")

print("\nResumen:", {NOMBRES[k]: conteo.get(k, 0) for k in ("3", "2", "1", "0")})
excedidas = sum(v for k, v in conteo.items() if int(k) > maximo)
if excedidas:
    print(f"[GATE] FALLA: {excedidas} tipos de alerta superan el riesgo permitido ({NOMBRES[str(maximo)]}).")
    sys.exit(1)
print("[GATE] OK: ninguna alerta supera el riesgo permitido.")
