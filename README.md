ISP Monitor ES — Esqueleto
Monitor de caídas de operadores españoles combinando varias fuentes.
Requisitos
Python 3.11, 3.12 o 3.13 (probado en 3.12 y 3.13).
Acceso a internet desde la máquina del cron.
DuckDB embebido (se instala vía pip).
Instalación
WSL Ubuntu (Python 3.12) — entorno de desarrollo/producción
python3 --version    # Python 3.12.3
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python test_detection.py
python calibration.py
Windows (Python 3.13) — entorno de desarrollo
python --version     # Python 3.13.7
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
python test_detection.py
python calibration.py
Nota Windows: el conector calidadtelecos usa psycopg2-binary que tiene wheels para Windows + Python 3.13. Si falla la instalación, ejecútalo sin ese conector (basta con que CALIDADTELECOS_DSN no esté definido).
Producción CNMC (cron en servidor Linux)
sudo apt install python3.12 python3.12-venv      # Ubuntu 22.04
# o ya viene incluido en Ubuntu 24.04
python3.12 -m venv /opt/isp_monitor/.venv
source /opt/isp_monitor/.venv/bin/activate
pip install -r requirements.txt
Estructura
isp_monitor/
├── config/
│   └── settings.py            # ASNs ES + parámetros
├── connectors/
│   ├── base.py                # Clase base común
│   ├── cloudflare_radar.py    # Tráfico HTTP por ASN
│   ├── pulse.py               # Internet Society Pulse (Netloss, shutdowns)
│   ├── ripestat.py            # BGP / visibilidad
│   ├── social.py              # Bluesky como proxy Downdetector
│   └── calidadtelecos.py      # Datos internos CNMC (vuestro diferencial)
├── detection/
│   └── zscore.py              # Baseline + anomalías + confirmación cruzada
├── storage/
│   └── db.py                  # DuckDB
├── dashboard/
│   └── app.py                 # Streamlit
├── run_cycle.py               # Punto de entrada del cron
└── requirements.txt
Instalación
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
Credenciales
export CLOUDFLARE_API_TOKEN="..."     # gratis con cuenta CF
export PULSE_API_TOKEN="..."          # gratis, registro en pulse.internetsociety.org
export CALIDADTELECOS_DSN="postgresql://user:pass@host:5432/db"
# Opcionales:
export DOWNDETECTOR_API_KEY=""        # de pago si lo contratáis
Uso
# Un ciclo manual
python run_cycle.py

# Cron cada 10 min
*/10 * * * * cd /opt/isp_monitor && /opt/isp_monitor/.venv/bin/python -m run_cycle

# Dashboard
streamlit run dashboard/app.py
Lógica de detección
Cada conector devuelve filas con el mismo esquema (timestamp, asn, operator, source, metric, value).
Se persiste en DuckDB (data/monitor.duckdb).
Baseline = media y desv. típica de los últimos 14 días por (asn, source, metric).
Anomalía = |z-score| >= 3 con al menos 50 muestras de baseline.
Confirmación cruzada: solo se considera caída real si 2+ fuentes detectan anomalía simultánea para el mismo operador. Esto reduce falsos positivos del canal social.
Puntos a completar antes de producción
Endpoints exactos de Pulse API: consultar la doc actual al solicitar el token.
Reemplazar alert() por integración real (correo CNMC, Teams, Slack).
Endurecer el conector social: detección de bots, geolocalización, idioma, clasificador de quejas reales vs ironía.
Adaptar la consulta SQL de calidadtelecos.py a vuestro esquema real de mediciones.
Considerar Prophet o EWMA si el z-score genera demasiado ruido en métricas con estacionalidad fuerte (tráfico HTTP tiene patrón diario muy marcado).
