"""
Detector estacional para métricas con patrón horario/semanal (Cloudflare HTTP).
Baseline = mediana + MAD por (asn, metric, dow, hour) con ventana de 4+ semanas.

Usar MAD en vez de std hace el detector robusto a picos previos
(por ejemplo, una caída la semana pasada no infla el umbral de esta).
"""
from datetime import datetime, timezone, timedelta
import numpy as np
import pandas as pd


def compute_seasonal_baseline(
    history: pd.DataFrame,
    window_days: int = 28,
) -> pd.DataFrame:
    """
    Baseline por (asn, source, metric, dow, hour).
    Devuelve mediana y MAD para cada combinación.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(days=window_days)
    h = history[history["timestamp"] >= cutoff].copy()
    if h.empty:
        return pd.DataFrame()

    h["dow"] = h["timestamp"].dt.dayofweek
    h["hour"] = h["timestamp"].dt.hour

    def _agg(g):
        med = g["value"].median()
        mad = (g["value"] - med).abs().median()
        return pd.Series({"median": med, "mad": mad, "count": len(g)})

    return (
        h.groupby(["asn", "source", "metric", "dow", "hour"])
        .apply(_agg)
        .reset_index()
    )


def detect_seasonal_anomalies(
    current: pd.DataFrame,
    baseline: pd.DataFrame,
    threshold: float = 4.0,
    min_samples: int = 3,
    min_drop_pct: float = 0.30,
) -> pd.DataFrame:
    """
    Anomalía si:
      - z robusto >= threshold (z = (value - median) / (1.4826 * mad))
      - Y el valor está al menos `min_drop_pct` por debajo de la mediana
        (queremos detectar caídas, no picos de tráfico)
    """
    if current.empty or baseline.empty:
        return pd.DataFrame()

    cur = current.copy()
    cur["dow"] = cur["timestamp"].dt.dayofweek
    cur["hour"] = cur["timestamp"].dt.hour

    merged = cur.merge(
        baseline,
        on=["asn", "source", "metric", "dow", "hour"],
        how="left",
    )
    merged = merged[merged["count"] >= min_samples].copy()
    if merged.empty:
        return merged

    # Z robusto basado en MAD
    sigma = 1.4826 * merged["mad"].replace(0, np.nan)
    merged["z_score"] = (merged["value"] - merged["median"]) / sigma
    merged["pct_change"] = (merged["value"] - merged["median"]) / merged["median"]
    merged["baseline"] = merged["median"]

    merged["anomaly"] = (
        (merged["z_score"] <= -threshold)
        & (merged["pct_change"] <= -min_drop_pct)
    )
    return merged[merged["anomaly"]]
