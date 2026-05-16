"""
Filtro de persistencia temporal para señales blandas.

Una observación aislada anómala puede ser:
  - Una sonda Atlas con problemas
  - Un retransmit puntual (probes DNS/HTTP)
  - Un pico de RSS por un único artículo (bandaancha)
  - Un blip de medición (calidadtelecos)

Solo si la anomalía se sostiene durante un periodo mínimo (con varias
observaciones anómalas seguidas) la consideramos real. Esto diferencia
ruido de señal sin tocar los umbrales de detección.

Las señales DURAS (Pulse netloss x3, BGP -15%, Atlas ping_loss x2)
ya incorporan persistencia en sus propias reglas. Este filtro es solo
para las blandas que vienen del z-score.
"""
from datetime import timedelta
import numpy as np
import pandas as pd


def require_persistence(
    soft_anomalies: pd.DataFrame,
    all_recent_obs: pd.DataFrame,
    baseline: pd.DataFrame,
    z_threshold: float = 2.5,
    min_duration_minutes: int = 10,
    min_observations: int = 2,
) -> pd.DataFrame:
    """
    Filtra `soft_anomalies` quedándose solo con (asn, source, metric)
    cuya anomalía se sostiene:
      - Al menos `min_observations` observaciones anómalas distintas
      - Cubriendo al menos `min_duration_minutes` minutos

    Para baselines NO estacionales (mean/std).
    """
    if soft_anomalies.empty or all_recent_obs.empty or baseline.empty:
        return pd.DataFrame()

    merged = all_recent_obs.merge(
        baseline, on=["asn", "source", "metric"], how="inner",
        suffixes=("", "_b"),
    )
    if merged.empty:
        return pd.DataFrame()

    merged["std"] = merged["std"].replace(0, np.nan)
    merged["z_score"] = (merged["value"] - merged["mean"]) / merged["std"]
    merged["is_anom"] = merged["z_score"].abs() >= z_threshold

    keep_keys = _persistent_keys(merged, min_observations, min_duration_minutes)
    if not keep_keys:
        return pd.DataFrame()

    mask = soft_anomalies.apply(
        lambda r: (r["asn"], r["source"], r["metric"]) in keep_keys,
        axis=1,
    )
    return soft_anomalies[mask]


def require_persistence_seasonal(
    soft_anomalies: pd.DataFrame,
    all_recent_obs: pd.DataFrame,
    seasonal_baseline: pd.DataFrame,
    z_threshold: float = 4.0,
    min_duration_minutes: int = 10,
    min_observations: int = 2,
) -> pd.DataFrame:
    """
    Variante para baselines estacionales (dow, hour) tipo Cloudflare.
    Solo detecta caídas (z negativo grande).
    """
    if soft_anomalies.empty or all_recent_obs.empty or seasonal_baseline.empty:
        return pd.DataFrame()

    obs = all_recent_obs.copy()
    obs["dow"] = obs["timestamp"].dt.dayofweek
    obs["hour"] = obs["timestamp"].dt.hour

    merged = obs.merge(
        seasonal_baseline,
        on=["asn", "source", "metric", "dow", "hour"],
        how="inner",
    )
    if merged.empty:
        return pd.DataFrame()

    sigma = 1.4826 * merged["mad"].replace(0, np.nan)
    merged["z_score"] = (merged["value"] - merged["median"]) / sigma
    merged["is_anom"] = merged["z_score"] <= -z_threshold

    keep_keys = _persistent_keys(merged, min_observations, min_duration_minutes)
    if not keep_keys:
        return pd.DataFrame()

    mask = soft_anomalies.apply(
        lambda r: (r["asn"], r["source"], r["metric"]) in keep_keys,
        axis=1,
    )
    return soft_anomalies[mask]


def _persistent_keys(merged, min_observations, min_duration_minutes):
    """Devuelve set de (asn, source, metric) que cumplen persistencia."""
    keep = set()
    for (asn, source, metric), g in merged.groupby(["asn", "source", "metric"]):
        anoms = g[g["is_anom"]].sort_values("timestamp")
        if len(anoms) < min_observations:
            continue
        dt = anoms["timestamp"].iloc[-1] - anoms["timestamp"].iloc[0]
        if dt < timedelta(minutes=min_duration_minutes):
            continue
        keep.add((asn, source, metric))
    return keep
