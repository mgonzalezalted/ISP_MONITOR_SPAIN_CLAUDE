"""
Cloudflare Radar: tráfico HTTP por ASN, en time-series.
Endpoint clave: /radar/http/timeseries/groups/{dim}?asn=...
Docs: https://developers.cloudflare.com/api/operations/radar-get-http-timeseries
"""
from datetime import datetime, timezone
import pandas as pd
from connectors.base import BaseConnector
from config.settings import CLOUDFLARE_API_TOKEN


class CloudflareRadarConnector(BaseConnector):
    source_name = "cloudflare"
    BASE_URL = "https://api.cloudflare.com/client/v4/radar"

    def fetch(self) -> pd.DataFrame:
        if not CLOUDFLARE_API_TOKEN:
            return self._empty_df()

        headers = {"Authorization": f"Bearer {CLOUDFLARE_API_TOKEN}"}
        rows = []

        for op in self.asns:
            # Volumen HTTP relativo en últimas 24h, granularidad 15m
            params = {
                "asn": op["asn"],
                "dateRange": "24h",
                "aggInterval": "15m",
                "format": "json",
            }
            data = self._get(
                f"{self.BASE_URL}/http/timeseries",
                headers=headers,
                params=params,
            )

            series = data.get("result", {}).get("serie_0", {})
            timestamps = series.get("timestamps", [])
            values = series.get("values", [])

            for ts_str, val in zip(timestamps, values):
                try:
                    ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                except Exception:
                    continue
                rows.append(self._make_row(
                    asn=op["asn"],
                    operator=op["label"],
                    metric="http_traffic_index",
                    value=float(val),
                    ts=ts,
                ))

        return pd.DataFrame(rows) if rows else self._empty_df()
