"""
Regla determinista para Internet Society Pulse Netloss.
Es la fuente más fiable: cuando el indicador de pérdida de tráfico
sube por encima del 20% durante 3 ventanas consecutivas, es caída.
Casi cero falsos positivos.
"""
from datetime import datetime, timezone, timedelta
import pandas as pd


def detect_pulse_netloss(
    history: pd.DataFrame,
    threshold: float = 0.20,
    consecutive_windows: int = 3,
    lookback_hours: int = 2,
) -> pd.DataFrame:
    """
    Mira las últimas `lookback_hours` de la métrica netloss_severity.
    Marca caída si los `consecutive_windows` valores más recientes por
    operador están por encima de `threshold`.
    """
    if history.empty:
        return pd.DataFrame()

    h = history[
        (history["source"] == "pulse")
        & (history["metric"] == "netloss_severity")
    ].copy()
    if h.empty:
        return pd.DataFrame()

    cutoff = datetime.now(timezone.utc) - timedelta(hours=lookback_hours)
    h = h[h["timestamp"] >= cutoff].sort_values("timestamp")

    out = []
    for (asn, operator), g in h.groupby(["asn", "operator"]):
        last = g.tail(consecutive_windows)
        if len(last) < consecutive_windows:
            continue
        if (last["value"] >= threshold).all():
            out.append({
                "timestamp": last["timestamp"].iloc[-1],
                "asn": asn,
                "operator": operator,
                "source": "pulse",
                "metric": "netloss_severity",
                "value": last["value"].iloc[-1],
                "baseline": threshold,
                "rule": f"netloss>{int(threshold*100)}% x{consecutive_windows}",
            })

    return pd.DataFrame(out)


def detect_pulse_shutdown(history: pd.DataFrame) -> pd.DataFrame:
    """
    Cualquier shutdown activo se trata como caída por definición.
    """
    if history.empty:
        return pd.DataFrame()
    h = history[
        (history["source"] == "pulse")
        & (history["metric"] == "shutdown_active")
        & (history["value"] >= 1.0)
    ].copy()
    if h.empty:
        return pd.DataFrame()

    cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
    h = h[h["timestamp"] >= cutoff]
    if h.empty:
        return pd.DataFrame()

    h["rule"] = "shutdown_active"
    h["baseline"] = 0.0
    return h
