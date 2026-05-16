"""
Regla determinista para RIPE Atlas.
Si la perdida de paquetes media de las sondas dentro de un ASN
supera el 50% durante 2 ventanas seguidas, es caida.

Ojo: si solo hay 1-2 sondas en el ASN, la senal es ruidosa.
Por eso exigimos un minimo de sondas reportando.
"""
from datetime import datetime, timezone, timedelta
import pandas as pd


def detect_atlas_ping_loss(
    history: pd.DataFrame,
    threshold: float = 0.50,
    consecutive_windows: int = 2,
    min_probes: int = 3,
    lookback_minutes: int = 30,
) -> pd.DataFrame:
    """
    Caida si:
      - perdida media >= threshold en `consecutive_windows` ventanas seguidas
      - Y al menos `min_probes` sondas reportando (para evitar ruido)
    """
    if history.empty:
        return pd.DataFrame()

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=lookback_minutes)
    h = history[
        (history["source"] == "ripe_atlas")
        & (history["timestamp"] >= cutoff)
    ].copy()
    if h.empty:
        return pd.DataFrame()

    # Pivota: una fila por (asn, ts) con perdida y nº sondas
    loss = h[h["metric"] == "atlas_ping_loss"]
    probes = h[h["metric"] == "atlas_probes_reporting"]
    if loss.empty or probes.empty:
        return pd.DataFrame()

    merged = loss.merge(
        probes[["asn", "operator", "timestamp", "value"]]
        .rename(columns={"value": "n_probes"}),
        on=["asn", "operator", "timestamp"], how="inner",
    ).sort_values("timestamp")

    out = []
    for (asn, operator), g in merged.groupby(["asn", "operator"]):
        last = g.tail(consecutive_windows)
        if len(last) < consecutive_windows:
            continue
        if (last["value"] >= threshold).all() \
           and (last["n_probes"] >= min_probes).all():
            out.append({
                "timestamp": last["timestamp"].iloc[-1],
                "asn": asn, "operator": operator,
                "source": "ripe_atlas",
                "metric": "atlas_ping_loss",
                "value": last["value"].iloc[-1],
                "baseline": threshold,
                "rule": f"atlas_loss>{int(threshold*100)}% x{consecutive_windows}",
            })

    return pd.DataFrame(out)
