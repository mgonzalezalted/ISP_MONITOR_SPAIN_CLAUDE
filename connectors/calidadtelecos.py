"""
Conector para calidadtelecos (PostgreSQL interno CNMC).
Aprovecha las mediciones reales de usuarios como señal crowdsourced
oficial: tasa de mediciones fallidas, latencia agregada por ASN/provincia.

Este es el diferencial frente a Downdetector: datos contrastados.
"""
from datetime import datetime, timezone, timedelta
import os
import pandas as pd
from connectors.base import BaseConnector


class CalidadTelecosConnector(BaseConnector):
    source_name = "calidadtelecos"

    def __init__(self, asns, dsn: str = None):
        super().__init__(asns)
        self.dsn = dsn or os.getenv("CALIDADTELECOS_DSN", "")

    def fetch(self) -> pd.DataFrame:
        if not self.dsn:
            return self._empty_df()

        try:
            import psycopg2
            import psycopg2.extras
        except ImportError:
            return self._empty_df()

        rows = []
        since = datetime.now(timezone.utc) - timedelta(minutes=15)

        # Consulta agregada por ASN en últimos 15 min.
        # Ajusta nombres de tabla/columnas a vuestro esquema real.
        sql = """
            SELECT
                asn,
                date_trunc('minute', measured_at) AS bucket,
                AVG(latency_ms)                   AS avg_latency,
                AVG(CASE WHEN failed THEN 1.0 ELSE 0.0 END) AS failure_rate,
                COUNT(*)                          AS n_measurements
            FROM measurements
            WHERE measured_at >= %s
              AND asn = ANY(%s)
            GROUP BY asn, bucket
            ORDER BY bucket;
        """
        asn_list = [op["asn"] for op in self.asns]
        label_by_asn = {op["asn"]: op["label"] for op in self.asns}

        try:
            with psycopg2.connect(self.dsn) as conn:
                with conn.cursor(cursor_factory=psycopg2.extras.DictCursor) as cur:
                    cur.execute(sql, (since, asn_list))
                    for r in cur.fetchall():
                        asn = r["asn"]
                        label = label_by_asn.get(asn, str(asn))
                        ts = r["bucket"]
                        rows.append(self._make_row(
                            asn=asn, operator=label,
                            metric="avg_latency_ms",
                            value=float(r["avg_latency"] or 0), ts=ts,
                        ))
                        rows.append(self._make_row(
                            asn=asn, operator=label,
                            metric="failure_rate",
                            value=float(r["failure_rate"] or 0), ts=ts,
                        ))
                        rows.append(self._make_row(
                            asn=asn, operator=label,
                            metric="n_measurements",
                            value=float(r["n_measurements"] or 0), ts=ts,
                        ))
        except Exception as e:
            import logging
            logging.getLogger(__name__).warning(f"calidadtelecos error: {e}")

        return pd.DataFrame(rows) if rows else self._empty_df()
