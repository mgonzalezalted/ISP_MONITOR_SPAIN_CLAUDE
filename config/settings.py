"""
Configuración central del monitor.
Edita ASNs y credenciales según necesidades.
"""
import os
from pathlib import Path

# Ruta base del proyecto
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

from config.isps import SPANISH_ISPS, as_legacy_dicts

# Compatibilidad hacia atras: connectors esperan lista de dicts.
# Fuente de verdad real: SPANISH_ISPS en config/isps.py
SPANISH_ASNS = as_legacy_dicts()

# Credenciales (cargar desde .env en producción)
CLOUDFLARE_API_TOKEN  = os.getenv("CLOUDFLARE_API_TOKEN", "")
PULSE_API_TOKEN       = os.getenv("PULSE_API_TOKEN", "")
DOWNDETECTOR_API_KEY  = os.getenv("DOWNDETECTOR_API_KEY", "")  # opcional, de pago
RIPE_ATLAS_API_KEY    = os.getenv("RIPE_ATLAS_API_KEY", "")    # solo para crear medidas

# Esquema común a todos los conectores
COMMON_SCHEMA = [
    "timestamp",   # datetime UTC
    "asn",         # int
    "operator",    # str (label)
    "source",      # str: pulse | cloudflare | ripe | downdetector | calidadtelecos
    "metric",      # str: traffic_drop | latency_ms | reports | bgp_anomaly | ...
    "value",       # float
    "baseline",    # float (opcional, lo calcula el detector)
]

# Parámetros de detección
BASELINE_WINDOW_DAYS = 14
ZSCORE_THRESHOLD     = 2.5   # más allá de esto => anomalía blanda
MIN_SAMPLES          = 50

# Persistencia temporal para soft signals (anti-ruido)
SOFT_MIN_DURATION_MINUTES   = 10   # la anomalía debe sostenerse
SOFT_MIN_OBSERVATIONS       = 2    # nº mínimo de observaciones anómalas en la ventana

# Reglas deterministas (alerta inmediata, no necesitan confirmación)
PULSE_NETLOSS_THRESHOLD     = 0.20   # 20%
PULSE_NETLOSS_WINDOWS       = 3      # ventanas consecutivas
BGP_PREFIX_DROP_PCT         = 0.15   # 15% caída de prefijos anunciados
BGP_REFERENCE_HOURS         = 6
CLOUDFLARE_SEASONAL_DAYS    = 28     # 4 semanas para baseline estacional
CLOUDFLARE_MIN_DROP_PCT     = 0.30   # caída mínima vs mediana horaria
IODA_EVENT_THRESHOLD        = 200    # score IODA mínimo para considerar caída
                                     # tras 1-2 meses, considerar subir a 250

# calidadtelecos (CNMC) - regla dura usando datos propios
CALIDADTELECOS_FAILURE_THRESHOLD = 0.30   # 30% de mediciones fallidas
CALIDADTELECOS_MIN_MEASUREMENTS  = 50     # mínimo de mediciones para que cuente
CALIDADTELECOS_CONSECUTIVE       = 2      # ventanas de 5 min seguidas
