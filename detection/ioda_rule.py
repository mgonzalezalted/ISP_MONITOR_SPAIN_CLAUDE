"""
Regla determinista para IODA.
IODA solo emite eventos cuando varias de sus 3 señales convergen,
así que un event activo es ya una caída casi confirmada por
expertos académicos (Georgia Tech). Score >= 200 suele ser
significativo según la documentación pública.
"""
from datetime import datetime, timezone, timedelta
import pandas as pd

try:
    from config.settings import IODA_EVENT_THRESHOLD as _DEFAULT_THRESHOLD
except ImportError:
    _DEFAULT_THRESHOLD = 200.0


def detect_ioda_event(
    history: pd.DataFrame,
    score_threshold: float = None,
    lookback_minutes: int = 30,
) -> pd.DataFrame:
    """Cualquier IODA event con score acumulado >= umbral en la ventana."""
    if score_threshold is None:
        score_threshold = _DEFAULT_THRESHOLD
    if history.empty:
        return pd.DataFrame()

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=lookback_minutes)
    h = history[
        (history["source"] == "ioda")
        & (history["metric"] == "ioda_event_score")
        & (history["timestamp"] >= cutoff)
        & (history["value"] >= score_threshold)
    ].copy()

    if h.empty:
        return pd.DataFrame()

    # Una fila por operador con el último valor
    out = (h.sort_values("timestamp")
             .groupby(["asn", "operator"])
             .tail(1)
             .copy())
    out["baseline"] = score_threshold
    out["rule"] = f"ioda_event_score>={int(score_threshold)}"
    return out
