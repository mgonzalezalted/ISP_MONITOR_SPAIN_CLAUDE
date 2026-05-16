"""
Detector de anomalías por z-score sobre baseline móvil.
Calcula baseline por (asn, source, metric) usando los últimos N días.
"""
from datetime import datetime, timezone, timedelta
import pandas as pd
import numpy as np
from typing import Tuple


def compute_baseline(history: pd.DataFrame, window_days: int = 14) -> pd.DataFrame:
    """
    history: DataFrame con COMMON_SCHEMA, historial completo.
    Devuelve DataFrame con (asn, source, metric, mean, std) por grupo.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(days=window_days)
    h = history[history["timestamp"] >= cutoff].copy()
    if h.empty:
        return pd.DataFrame(columns=["asn", "source", "metric", "mean", "std"])

    grouped = (
        h.groupby(["asn", "source", "metric"])["value"]
        .agg(["mean", "std", "count"])
        .reset_index()
    )
    return grouped


def detect_anomalies(
    current: pd.DataFrame,
    baseline: pd.DataFrame,
    z_threshold: float = 3.0,
    min_samples: int = 50,
) -> pd.DataFrame:
    """
    Compara observaciones actuales contra baseline.
    Devuelve subconjunto de 'current' con columna z_score y anomaly=True.
    """
    if current.empty or baseline.empty:
        return pd.DataFrame()

    merged = current.merge(
        baseline, on=["asn", "source", "metric"], how="left", suffixes=("", "_b")
    )
    merged = merged[merged["count"] >= min_samples].copy()
    merged["std"] = merged["std"].replace(0, np.nan)
    merged["z_score"] = (merged["value"] - merged["mean"]) / merged["std"]
    merged["baseline"] = merged["mean"]
    merged["anomaly"] = merged["z_score"].abs() >= z_threshold

    return merged[merged["anomaly"]]


def cross_source_confirmation(
    anomalies: pd.DataFrame, min_sources: int = 2
) -> pd.DataFrame:
    """
    Una caída real suele aparecer en varias fuentes a la vez.
    Devuelve operadores con >= min_sources fuentes en anomalía simultánea.
    """
    if anomalies.empty:
        return pd.DataFrame()

    confirmed = (
        anomalies.groupby("operator")["source"]
        .nunique()
        .reset_index(name="n_sources")
    )
    return confirmed[confirmed["n_sources"] >= min_sources]
