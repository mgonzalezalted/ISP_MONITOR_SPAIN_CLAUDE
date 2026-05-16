"""
Internet Society Pulse: indicadores de pérdida de tráfico (Netloss) y shutdowns.
La API requiere registro: https://pulse.internetsociety.org/en/api/
Endpoints (consulta la doc; los paths pueden variar):
- /api/v1/netloss/  -> eventos de pérdida de tráfico
- /api/v1/shutdowns/ -> apagones
"""
from datetime import datetime, timezone, timedelta
import pandas as pd
from connectors.base import BaseConnector
from config.settings import PULSE_API_TOKEN


class PulseConnector(BaseConnector):
    source_name = "pulse"
    BASE_URL = "https://pulse.internetsociety.org/api/v1"

    def fetch(self) -> pd.DataFrame:
        if not PULSE_API_TOKEN:
            return self._empty_df()

        headers = {"Authorization": f"Token {PULSE_API_TOKEN}"}
        rows = []
        since = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()

        # 1) Netloss (eventos por ASN)
        for op in self.asns:
            data = self._get(
                f"{self.BASE_URL}/netloss/",
                headers=headers,
                params={"asn": op["asn"], "since": since},
            )
            for event in data.get("results", []):
                rows.append(self._make_row(
                    asn=op["asn"],
                    operator=op["label"],
                    metric="netloss_severity",
                    value=float(event.get("severity", 1.0)),
                    ts=self._parse_ts(event.get("start_time")),
                ))

        # 2) Shutdowns a nivel país (ES)
        data = self._get(
            f"{self.BASE_URL}/shutdowns/",
            headers=headers,
            params={"country": "ES", "since": since},
        )
        for event in data.get("results", []):
            # Aplica a todos los ASN del país
            for op in self.asns:
                rows.append(self._make_row(
                    asn=op["asn"],
                    operator=op["label"],
                    metric="shutdown_active",
                    value=1.0,
                    ts=self._parse_ts(event.get("start_time")),
                ))

        return pd.DataFrame(rows) if rows else self._empty_df()

    @staticmethod
    def _parse_ts(s: str) -> datetime:
        if not s:
            return datetime.now(timezone.utc)
        try:
            return datetime.fromisoformat(s.replace("Z", "+00:00"))
        except Exception:
            return datetime.now(timezone.utc)
