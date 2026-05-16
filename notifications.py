"""
Notificador de alertas: persiste en BD y, opcionalmente, envía a Teams.

Activación de Teams: definir variable de entorno TEAMS_WEBHOOK_URL.
Sin variable → solo persiste en BD y loggea, no falla.

Formato Teams: tarjeta MessageCard simple. Para evitar inundar el canal
en una caída prolongada, sólo se envía una notificación por operador
si no ha habido alerta para ese operador en los últimos `dedupe_minutes`.
"""
import logging
import os
from datetime import datetime, timezone, timedelta
import pandas as pd
import requests

log = logging.getLogger(__name__)


def build_alert_rows(hard: pd.DataFrame, soft_confirmed: pd.DataFrame,
                     monitor_ok: bool) -> pd.DataFrame:
    """Construye filas para la tabla `alerts` a partir de hard+soft_confirmed."""
    rows = []
    ts = datetime.now(timezone.utc)

    if not hard.empty:
        for op, g in hard.groupby("operator"):
            rules = g["rule"].unique().tolist() if "rule" in g.columns else []
            sources = g["source"].unique().tolist()
            asn = int(g["asn"].iloc[0]) if not g["asn"].isna().all() else 0
            rows.append({
                "timestamp": ts, "severity": "CRITICAL",
                "operator": op, "asn": asn,
                "rules": ",".join(rules),
                "sources": ",".join(sources),
                "monitor_ok": monitor_ok,
                "details": f"{len(g)} regla(s) dura(s) disparadas",
            })

    if not soft_confirmed.empty:
        for op, g in soft_confirmed.groupby("operator"):
            if not hard.empty and op in set(hard["operator"]):
                continue   # ya cubierto por dura
            sources = g["source"].unique().tolist()
            asn = int(g["asn"].iloc[0]) if not g["asn"].isna().all() else 0
            rows.append({
                "timestamp": ts, "severity": "WARNING",
                "operator": op, "asn": asn,
                "rules": "",
                "sources": ",".join(sources),
                "monitor_ok": monitor_ok,
                "details": f"Anomalia estadistica confirmada por {len(sources)} fuente(s)",
            })

    return pd.DataFrame(rows) if rows else pd.DataFrame()


def should_send_teams(operator: str, severity: str,
                      recent_alerts: pd.DataFrame,
                      dedupe_minutes: int = 30) -> bool:
    """No reenviar Teams para el mismo operador si ya hubo alerta reciente."""
    if recent_alerts is None or recent_alerts.empty:
        return True
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=dedupe_minutes)
    same_op_recent = recent_alerts[
        (recent_alerts["operator"] == operator)
        & (recent_alerts["severity"] == severity)
        & (recent_alerts["timestamp"] >= cutoff)
    ]
    return same_op_recent.empty


def send_teams(alert_row: dict, explanation: str = None,
               severity_label: str = None) -> bool:
    """Envía una tarjeta a Teams. Devuelve True si OK, False si error."""
    url = os.getenv("TEAMS_WEBHOOK_URL", "")
    if not url:
        return False
    color = "FF0000" if alert_row["severity"] == "CRITICAL" else "FFA500"
    monitor_note = "" if alert_row.get("monitor_ok") \
                     else " ⚠️ MONITOR DEGRADADO"
    title_severity = severity_label or alert_row["severity"]
    card = {
        "@type": "MessageCard",
        "@context": "https://schema.org/extensions",
        "themeColor": color,
        "summary": f"Caida {alert_row['operator']}",
        "title": f"{title_severity}: {alert_row['operator']}"
                 f"{monitor_note}",
        "text": explanation or "",
        "sections": [{
            "facts": [
                {"name": "Operador", "value": alert_row["operator"]},
                {"name": "ASN",      "value": str(alert_row.get("asn", ""))},
                {"name": "Reglas",   "value": alert_row.get("rules") or "-"},
                {"name": "Fuentes",  "value": alert_row.get("sources") or "-"},
                {"name": "Detalle",  "value": alert_row.get("details", "")},
                {"name": "Timestamp UTC",
                 "value": str(alert_row["timestamp"])},
            ],
        }],
    }
    try:
        r = requests.post(url, json=card, timeout=10)
        r.raise_for_status()
        return True
    except Exception as e:
        log.warning(f"Teams webhook fallo: {e}")
        return False


def notify(hard: pd.DataFrame, soft_confirmed: pd.DataFrame,
           monitor_ok: bool, recent_alerts: pd.DataFrame = None) -> pd.DataFrame:
    """
    1. Construye las filas de alerta.
    2. Para cada una, envía Teams (si configurado, y no es duplicado reciente).
    3. Devuelve el DataFrame de alertas para que el orquestador lo persista.
    """
    alerts = build_alert_rows(hard, soft_confirmed, monitor_ok)
    if alerts.empty:
        return alerts

    webhook_configured = bool(os.getenv("TEAMS_WEBHOOK_URL", ""))
    if webhook_configured:
        # Lazy imports para no romper si alguien usa notifications
        # sin el resto del paquete
        try:
            from detection.classification import classify_and_explain
            from config.isps import get_isp
        except ImportError:
            classify_and_explain = None
            get_isp = None

        sent = 0
        for _, row in alerts.iterrows():
            if not should_send_teams(row["operator"], row["severity"],
                                     recent_alerts):
                continue

            explanation = None
            sev_label = None
            if classify_and_explain is not None:
                isp = get_isp(row["operator"]) if get_isp else None
                cls = classify_and_explain(
                    {
                        "operator": row["operator"],
                        "state": "confirmed"
                            if row["severity"] == "CRITICAL" else "opened",
                        "confidence": 100 if row["severity"] == "CRITICAL"
                            else 50,
                        "sources_confirming": row.get("sources", ""),
                        "rules_fired": row.get("rules", ""),
                        "opened_at": row["timestamp"],
                        "updated_at": row["timestamp"],
                    },
                    market_share=isp.market_share if isp else 0.0,
                    legal_name=isp.legal_name if isp else row["operator"],
                )
                explanation = cls["explanation"]
                sev_label = f"{cls['severity_emoji']} {cls['severity'].upper()} - {cls['type_label']}"

            if send_teams(row.to_dict(), explanation=explanation,
                          severity_label=sev_label):
                sent += 1
        log.info(f"Teams: {sent}/{len(alerts)} notificaciones enviadas")
    else:
        log.info("TEAMS_WEBHOOK_URL no configurado, solo persistencia en BD")

    return alerts
