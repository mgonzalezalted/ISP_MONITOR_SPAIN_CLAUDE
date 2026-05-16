"""
RIPEstat: API pública (sin token) para datos BGP, anuncios y visibilidad.
Útil como confirmación de anomalías estructurales.
Docs: https://stat.ripe.net/docs/data_api
"""
from datetime import datetime, timezone
import pandas as pd
from connectors.base import BaseConnector


class RIPEStatConnector(BaseConnector):
    source_name = "ripe"
    BASE_URL = "https://stat.ripe.net/data"

    def fetch(self) -> pd.DataFrame:
        rows = []
        ts = datetime.now(timezone.utc)

        for op in self.asns:
            # 1) Número de prefijos IPv4/IPv6 anunciados
            data = self._get(
                f"{self.BASE_URL}/announced-prefixes/data.json",
                params={"resource": f"AS{op['asn']}"},
            )
            prefixes = data.get("data", {}).get("prefixes", [])
            rows.append(self._make_row(
                asn=op["asn"], operator=op["label"],
                metric="announced_prefixes_count",
                value=len(prefixes), ts=ts,
            ))

            # 2) Visibilidad BGP (RIS peers que ven al AS)
            data = self._get(
                f"{self.BASE_URL}/visibility/data.json",
                params={"resource": f"AS{op['asn']}"},
            )
            visibility = data.get("data", {}).get("visibility", {})
            v4 = visibility.get("v4", {}).get("ris_peers_seeing", 0)
            rows.append(self._make_row(
                asn=op["asn"], operator=op["label"],
                metric="bgp_visibility_v4",
                value=float(v4), ts=ts,
            ))

        return pd.DataFrame(rows) if rows else self._empty_df()
