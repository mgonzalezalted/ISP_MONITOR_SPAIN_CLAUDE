"""
Reglas deterministas para señales BGP (RIPEstat).
No usamos z-score: una caída sostenida del número de prefijos
anunciados por encima del 15% es, por definición, una caída.
"""
from datetime import datetime, timezone, timedelta
import pandas as pd


def detect_bgp_prefix_drop(
    history: pd.DataFrame,
    reference_hours: int = 6,
    drop_pct: float = 0.15,
    sustain_minutes: int = 15,
) -> pd.DataFrame:
    """
    Compara la mediana de prefijos anunciados de la última `sustain_minutes`
    contra la mediana de las `reference_hours` previas.
    Marca como caída si la bajada es >= drop_pct.
    """
    if history.empty:
        return pd.DataFrame()

    h = history[
        (history["source"] == "ripe")
        & (history["metric"] == "announced_prefixes_count")
    ].copy()
    if h.empty:
        return pd.DataFrame()

    now = datetime.now(timezone.utc)
    recent_cutoff = now - timedelta(minutes=sustain_minutes)
    ref_start = now - timedelta(hours=reference_hours)
    ref_end = recent_cutoff

    out = []
    for (asn, operator), g in h.groupby(["asn", "operator"]):
        recent = g[g["timestamp"] >= recent_cutoff]["value"]
        ref = g[(g["timestamp"] >= ref_start) & (g["timestamp"] < ref_end)]["value"]
        if recent.empty or ref.empty:
            continue

        recent_med = recent.median()
        ref_med = ref.median()
        if ref_med <= 0:
            continue

        change = (recent_med - ref_med) / ref_med
        if change <= -drop_pct:
            out.append({
                "timestamp": now,
                "asn": asn,
                "operator": operator,
                "source": "ripe",
                "metric": "announced_prefixes_count",
                "value": recent_med,
                "baseline": ref_med,
                "pct_change": change,
                "rule": f"prefix_drop>{int(drop_pct*100)}%",
            })

    return pd.DataFrame(out)
