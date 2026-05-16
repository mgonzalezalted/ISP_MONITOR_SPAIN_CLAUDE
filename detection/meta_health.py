"""
Meta-monitorización: vigila la salud del propio monitor.

Una caída del monitor sin avisar es peor que un falso positivo.
Comprueba que cada fuente está aportando datos recientemente.
Si una fuente lleva tiempo sin escribir, algo va mal:
  - API caída o cambio de schema
  - Credencial expirada
  - Rate limit
  - Bug en el conector tras un cambio
"""
from datetime import datetime, timezone, timedelta
import pandas as pd

# Cuánto tiempo puede pasar sin datos antes de considerar una
# fuente "muda". Distinto por fuente porque sus cadencias varían.
SOURCE_FRESHNESS_MAX_MINUTES = {
    "cloudflare":     30,
    "pulse":          60,
    "ripe":           30,
    "ripe_atlas":     20,
    "probe":          20,
    "calidadtelecos": 30,
    "social":         60,
    "bandaancha":    180,    # RSS, granularidad gruesa
    "ioda":           60,
}

# Cuántas observaciones se esperan como mínimo en la ventana de salud
MIN_OBS_IN_HEALTH_WINDOW = 1


def assess_source_health(recent_obs: pd.DataFrame) -> pd.DataFrame:
    """
    Devuelve un DataFrame con (source, last_seen, age_minutes,
    n_observations, status) por cada fuente esperada.
    """
    now = datetime.now(timezone.utc)
    out = []
    for source, max_age in SOURCE_FRESHNESS_MAX_MINUTES.items():
        sub = recent_obs[recent_obs["source"] == source]
        if sub.empty:
            out.append({
                "source": source,
                "last_seen": None,
                "age_minutes": None,
                "n_observations": 0,
                "max_age_minutes": max_age,
                "status": "DOWN",
            })
            continue
        last_ts = sub["timestamp"].max()
        age = (now - last_ts).total_seconds() / 60.0
        n = len(sub)
        if age > max_age or n < MIN_OBS_IN_HEALTH_WINDOW:
            status = "STALE"
        else:
            status = "OK"
        out.append({
            "source": source,
            "last_seen": last_ts,
            "age_minutes": round(age, 1),
            "n_observations": int(n),
            "max_age_minutes": max_age,
            "status": status,
        })
    return pd.DataFrame(out)


def overall_health(source_health: pd.DataFrame) -> dict:
    """Resumen agregado: confianza global del monitor (0..1)."""
    if source_health.empty:
        return {"score": 0.0, "ok": 0, "stale": 0, "down": 0, "verdict": "UNKNOWN"}
    counts = source_health["status"].value_counts().to_dict()
    ok = counts.get("OK", 0)
    stale = counts.get("STALE", 0)
    down = counts.get("DOWN", 0)
    total = ok + stale + down
    score = ok / total if total else 0.0
    if score >= 0.8:
        verdict = "HEALTHY"
    elif score >= 0.5:
        verdict = "DEGRADED"
    else:
        verdict = "UNRELIABLE"
    return {
        "score": round(score, 2),
        "ok": ok, "stale": stale, "down": down,
        "verdict": verdict,
    }
