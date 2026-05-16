"""
RIPE Atlas connector.
Estrategia: medir desde DENTRO de cada ASN español usando sondas
conectadas en ese ASN. Si un porcentaje alto de sondas en AS X no
puede hacer ping a Internet, AS X está caído (o degradado).

Dos modos:
  A) "live": crea medidas one-off cada ciclo (consume creditos).
     Ideal con cuenta de miembro RIPE NCC (1M creditos/mes gratis).
  B) "scheduled": lee resultados de medidas periodicas ya creadas
     (definidas una vez en https://atlas.ripe.net y referenciadas
     por ID en config). MAS BARATO y robusto: las medidas siguen
     ejecutandose aunque este conector falle.

Recomendado: modo B en produccion. Modo A util para debugging
o para ad-hoc cuando una alerta de otra fuente dispara.

Targets sugeridos para los pings:
  - 1.1.1.1 (Cloudflare): rapido y estable
  - 8.8.8.8 (Google):     idem
  - k.root-servers.net:   root DNS, gestionado por RIPE NCC

Docs API: https://atlas.ripe.net/docs/apis/rest-api-reference/
"""
from datetime import datetime, timezone, timedelta
import os
import pandas as pd
import requests
from connectors.base import BaseConnector


# IDs de medidas periodicas pre-creadas en RIPE Atlas (modo B).
# Estructura: {asn: {"ping_msm_id": int, "dns_msm_id": int}}
# Hay que crearlas una sola vez via UI de Atlas con probe filter "asn = X"
# y target 1.1.1.1 (ping) y k.root-servers.net (dns).
SCHEDULED_MEASUREMENTS = {
    3352:  {"ping_msm_id": None, "dns_msm_id": None},   # Movistar
    12479: {"ping_msm_id": None, "dns_msm_id": None},   # Orange
    12715: {"ping_msm_id": None, "dns_msm_id": None},   # MasMovil
    6739:  {"ping_msm_id": None, "dns_msm_id": None},   # Vodafone
    35699: {"ping_msm_id": None, "dns_msm_id": None},   # Digi
    16338: {"ping_msm_id": None, "dns_msm_id": None},   # Euskaltel
}


class RipeAtlasConnector(BaseConnector):
    source_name = "ripe_atlas"
    BASE = "https://atlas.ripe.net/api/v2"

    def __init__(self, asns, api_key: str = None, mode: str = "scheduled"):
        super().__init__(asns)
        self.api_key = api_key or os.getenv("RIPE_ATLAS_API_KEY", "")
        self.mode = mode  # "scheduled" o "live"

    def fetch(self) -> pd.DataFrame:
        if self.mode == "scheduled":
            return self._fetch_scheduled()
        elif self.mode == "live":
            return self._fetch_live()
        return self._empty_df()

    # ------------------------------------------------------------------
    # Modo SCHEDULED: lee resultados de medidas periodicas ya existentes
    # ------------------------------------------------------------------
    def _fetch_scheduled(self) -> pd.DataFrame:
        rows = []
        ts_now = datetime.now(timezone.utc)
        # Ventana: ultimos 10 minutos
        start = int((ts_now - timedelta(minutes=10)).timestamp())
        stop  = int(ts_now.timestamp())

        for op in self.asns:
            cfg = SCHEDULED_MEASUREMENTS.get(op["asn"], {})
            ping_id = cfg.get("ping_msm_id")
            dns_id  = cfg.get("dns_msm_id")

            if ping_id:
                rows.extend(self._read_ping_results(
                    ping_id, op, start, stop, ts_now
                ))
            if dns_id:
                rows.extend(self._read_dns_results(
                    dns_id, op, start, stop, ts_now
                ))

        return pd.DataFrame(rows) if rows else self._empty_df()

    def _read_ping_results(self, msm_id, op, start, stop, ts_now):
        """Lee resultados de una medida ping y los agrega."""
        url = f"{self.BASE}/measurements/{msm_id}/results/"
        params = {"start": start, "stop": stop, "format": "json"}
        try:
            r = requests.get(url, params=params, timeout=self.timeout)
            r.raise_for_status()
            results = r.json()
        except Exception as e:
            import logging
            logging.getLogger(__name__).warning(
                f"ripe_atlas read ping {msm_id}: {e}"
            )
            return []

        # results es lista de dicts, uno por (probe, timestamp)
        # Campos clave: "avg" (RTT medio), "sent", "rcvd", "prb_id"
        rtts, losses, probes = [], [], set()
        for r in results:
            probes.add(r.get("prb_id"))
            sent = r.get("sent", 0)
            rcvd = r.get("rcvd", 0)
            if sent > 0:
                losses.append(1.0 - (rcvd / sent))
            avg = r.get("avg")
            if avg is not None and avg >= 0:
                rtts.append(avg)

        out = []
        if probes:
            avg_loss = sum(losses) / len(losses) if losses else 0.0
            out.append(self._make_row(
                asn=op["asn"], operator=op["label"],
                metric="atlas_ping_loss",
                value=float(avg_loss), ts=ts_now,
            ))
            out.append(self._make_row(
                asn=op["asn"], operator=op["label"],
                metric="atlas_probes_reporting",
                value=float(len(probes)), ts=ts_now,
            ))
            if rtts:
                out.append(self._make_row(
                    asn=op["asn"], operator=op["label"],
                    metric="atlas_ping_rtt_ms",
                    value=float(sum(rtts) / len(rtts)), ts=ts_now,
                ))
        return out

    def _read_dns_results(self, msm_id, op, start, stop, ts_now):
        url = f"{self.BASE}/measurements/{msm_id}/results/"
        params = {"start": start, "stop": stop, "format": "json"}
        try:
            r = requests.get(url, params=params, timeout=self.timeout)
            r.raise_for_status()
            results = r.json()
        except Exception:
            return []

        ok, total = 0, 0
        for r in results:
            total += 1
            # DNS lookup: si hay 'result' y 'rt' y no hay 'error', OK
            if r.get("error"):
                continue
            if isinstance(r.get("result"), dict) and r["result"].get("rt"):
                ok += 1

        if total == 0:
            return []
        return [self._make_row(
            asn=op["asn"], operator=op["label"],
            metric="atlas_dns_failure_rate",
            value=float(1.0 - (ok / total)),
            ts=ts_now,
        )]

    # ------------------------------------------------------------------
    # Modo LIVE: crea medidas one-off (gasta creditos cada ciclo)
    # ------------------------------------------------------------------
    def _fetch_live(self) -> pd.DataFrame:
        if not self.api_key:
            import logging
            logging.getLogger(__name__).warning(
                "ripe_atlas live mode requiere RIPE_ATLAS_API_KEY"
            )
            return self._empty_df()
        # Implementacion omitida en este esqueleto: para uso ad-hoc
        # ver scripts/atlas_oneoff.py
        return self._empty_df()
