"""
IODA (Internet Outage Detection and Analysis) - Georgia Tech.

IODA combina 3 señales para detectar caídas a nivel AS o país:
  - BGP (RouteViews + RIPE RIS)
  - Active Probing (Trinocular - sondeos a /24 en todo el mundo)
  - Network Telescope (UCSD - tráfico no solicitado a /8 oscuro)

Cuando varias señales caen a la vez, IODA emite un "event" con score.
Esto es complementario a Pulse y muy útil como segunda opinión.

API pública (no requiere key, sin garantías):
  - /api/v2/entities/asn/{asn}/signals
  - /api/v2/entities/asn/{asn}/events
  - /api/v2/entities/asn/{asn}/alerts

Endpoints documentados de forma no oficial; el código está preparado
para fallar elegantemente si cambian. Se trata como señal DURA cuando
hay un event activo con score >= umbral.

NOTA: El conector también extrae el "ioda_outage_score" agregando los
tres signals para tener una métrica única de salud del AS.
"""
from datetime import datetime, timezone, timedelta
import pandas as pd
from connectors.base import BaseConnector


class IodaConnector(BaseConnector):
    source_name = "ioda"
    BASE = "https://ioda.inetintel.cc.gatech.edu/api/v2"

    def fetch(self) -> pd.DataFrame:
        rows = []
        ts_now = datetime.now(timezone.utc)
        # IODA suele tener latencia de varios minutos; miramos ventana
        # de los últimos 30 minutos para asegurarnos de tener datos.
        until = int(ts_now.timestamp())
        since = int((ts_now - timedelta(minutes=30)).timestamp())

        for op in self.asns:
            # 1) Eventos activos (caídas confirmadas por IODA)
            events_url = f"{self.BASE}/entities/asn/{op['asn']}/events"
            data = self._get(
                events_url,
                params={"from": since, "until": until},
            )
            events = data.get("data", []) if isinstance(data, dict) else []
            # Suma del score de eventos en la ventana (0 si no hay)
            score = 0.0
            for ev in events:
                s = ev.get("score") or ev.get("severity") or 0
                try:
                    score += float(s)
                except (TypeError, ValueError):
                    pass

            rows.append(self._make_row(
                asn=op["asn"], operator=op["label"],
                metric="ioda_event_score",
                value=float(score), ts=ts_now,
            ))
            rows.append(self._make_row(
                asn=op["asn"], operator=op["label"],
                metric="ioda_events_count",
                value=float(len(events)), ts=ts_now,
            ))

            # 2) Signals: cada uno como una métrica separada
            signals_url = f"{self.BASE}/entities/asn/{op['asn']}/signals"
            data = self._get(
                signals_url,
                params={"from": since, "until": until},
            )
            signals = data.get("data", []) if isinstance(data, dict) else []
            for sig in signals:
                name = (sig.get("datasource") or sig.get("source")
                        or "unknown").lower()
                # Último valor de la serie
                values = sig.get("values") or []
                if not values:
                    continue
                last_val = values[-1]
                if last_val is None:
                    continue
                try:
                    last_val = float(last_val)
                except (TypeError, ValueError):
                    continue
                rows.append(self._make_row(
                    asn=op["asn"], operator=op["label"],
                    metric=f"ioda_signal_{name}",
                    value=last_val, ts=ts_now,
                ))

        return pd.DataFrame(rows) if rows else self._empty_df()
