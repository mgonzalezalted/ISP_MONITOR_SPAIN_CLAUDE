"""
Regla determinista para calidadtelecos (datos propios CNMC).

A diferencia del resto de fuentes externas, las mediciones de
calidadtelecos vienen de usuarios reales contratando los operadores
en España. Si el ratio de mediciones fallidas sobre el total supera
un umbral durante varias ventanas seguidas Y hay un volumen mínimo
de mediciones (para evitar ruido por poca actividad), es señal dura.

Esto es el diferencial regulatorio de CNMC frente a Downdetector:
datos contrastados y oficialmente reportables.
"""
from datetime import datetime, timezone, timedelta
import pandas as pd

try:
    from config.settings import (
        CALIDADTELECOS_FAILURE_THRESHOLD as _FAIL,
        CALIDADTELECOS_MIN_MEASUREMENTS as _MIN,
        CALIDADTELECOS_CONSECUTIVE as _CONS,
    )
except ImportError:
    _FAIL, _MIN, _CONS = 0.30, 50, 2


def detect_calidadtelecos_failure(
    history: pd.DataFrame,
    failure_threshold: float = None,
    min_measurements: int = None,
    consecutive_windows: int = None,
    lookback_minutes: int = 30,
) -> pd.DataFrame:
    """
    Caída si en las `consecutive_windows` últimas ventanas con
    suficientes mediciones (n_measurements >= min_measurements):
      - failure_rate >= failure_threshold
    """
    if failure_threshold is None:
        failure_threshold = _FAIL
    if min_measurements is None:
        min_measurements = _MIN
    if consecutive_windows is None:
        consecutive_windows = _CONS

    if history.empty:
        return pd.DataFrame()

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=lookback_minutes)
    h = history[
        (history["source"] == "calidadtelecos")
        & (history["timestamp"] >= cutoff)
    ].copy()
    if h.empty:
        return pd.DataFrame()

    # Pivotar: una fila por (asn, ts) con failure_rate y n_measurements
    fr = h[h["metric"] == "failure_rate"]
    nm = h[h["metric"] == "n_measurements"]
    if fr.empty or nm.empty:
        return pd.DataFrame()

    merged = fr.merge(
        nm[["asn", "operator", "timestamp", "value"]]
          .rename(columns={"value": "n_meas"}),
        on=["asn", "operator", "timestamp"], how="inner",
    ).sort_values("timestamp")

    out = []
    for (asn, operator), g in merged.groupby(["asn", "operator"]):
        last = g.tail(consecutive_windows)
        if len(last) < consecutive_windows:
            continue
        # Solo cuenta si hay volumen suficiente en todas las ventanas
        if (last["n_meas"] < min_measurements).any():
            continue
        if (last["value"] >= failure_threshold).all():
            out.append({
                "timestamp": last["timestamp"].iloc[-1],
                "asn": asn, "operator": operator,
                "source": "calidadtelecos",
                "metric": "failure_rate",
                "value": last["value"].iloc[-1],
                "baseline": failure_threshold,
                "rule": f"calidadtelecos_failure>={int(failure_threshold*100)}%"
                        f" x{consecutive_windows}",
            })

    return pd.DataFrame(out)
