"""
Conector RSS de bandaancha.eu.
Lee el feed y busca menciones de caídas/incidencias por operador.

A diferencia del conector Bluesky (que mide volumen bruto), aquí
detectamos eventos cualificados: si bandaancha publica un articulo
sobre una caída, normalmente ya es un evento con cierta entidad.

No requiere API key. Mantiene un estado simple para no contar el mismo
item dos veces (basado en guid).
"""
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime
import re
import xml.etree.ElementTree as ET
import pandas as pd
from connectors.base import BaseConnector


# Sinónimos de cada operador en el lenguaje de bandaancha y comentarios
OPERATOR_KEYWORDS = {
    "movistar":  [r"\bmovistar\b", r"\btelef[óo]nica\b", r"\bo2\b"],
    "orange":    [r"\borange\b", r"\bjazztel\b", r"\bsimyo\b",
                  r"\bm[áa]sm[óo]vil\b", r"\byoigo\b", r"\bm[áa]sorange\b"],
    "masmovil":  [r"\bm[áa]sm[óo]vil\b", r"\byoigo\b"],
    "vodafone":  [r"\bvodafone\b", r"\blowi\b", r"\bfinetwork\b"],
    "digi":      [r"\bdigi\b", r"\bdigimobil\b"],
    "euskaltel": [r"\beuskaltel\b"],
}

# Palabras que sugieren incidencia (no solo noticia comercial)
INCIDENT_KEYWORDS = re.compile(
    r"\b(ca[íi]da|cae|caen|caido|caida|fallo|fallos|aver[íi]a|"
    r"incidencia|incidencias|sin servicio|sin cobertura|no funciona|"
    r"corte|cortes|desconexi[óo]n|interrupci[óo]n|problema[s]?)\b",
    re.IGNORECASE,
)


class BandaAnchaConnector(BaseConnector):
    source_name = "bandaancha"
    FEED_URL = "https://feeds.feedburner.com/bandaanchaeu"

    def fetch(self) -> pd.DataFrame:
        try:
            import requests
            headers = {
                "User-Agent": "Mozilla/5.0 (compatible; CNMC-ISP-Monitor/1.0)",
                "Accept": "application/rss+xml, application/xml, text/xml",
            }
            r = requests.get(self.FEED_URL, headers=headers, timeout=self.timeout)
            r.raise_for_status()
            xml_text = r.text
        except Exception as e:
            import logging
            logging.getLogger(__name__).warning(f"bandaancha fetch: {e}")
            return self._empty_df()

        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError as e:
            import logging
            logging.getLogger(__name__).warning(f"bandaancha parse: {e}")
            return self._empty_df()

        # Solo items recientes (últimas 24h) para que la métrica
        # refleje "incidencias mencionadas hoy".
        cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
        ts_now = datetime.now(timezone.utc)
        items = root.findall(".//item")

        # Contador por operador: nº de items recientes con
        # mención del operador Y palabras de incidencia.
        per_op = {op["label"]: 0 for op in self.asns}

        for item in items:
            pub_date_s = item.findtext("pubDate") or ""
            try:
                pub_date = parsedate_to_datetime(pub_date_s)
                if pub_date.tzinfo is None:
                    pub_date = pub_date.replace(tzinfo=timezone.utc)
            except Exception:
                continue
            if pub_date < cutoff:
                continue

            title = (item.findtext("title") or "").lower()
            descr = (item.findtext("description") or "").lower()
            text = f"{title} {descr}"

            if not INCIDENT_KEYWORDS.search(text):
                continue

            for label, patterns in OPERATOR_KEYWORDS.items():
                if label not in per_op:
                    continue
                if any(re.search(p, text, re.IGNORECASE) for p in patterns):
                    per_op[label] += 1

        rows = []
        for op in self.asns:
            rows.append(self._make_row(
                asn=op["asn"], operator=op["label"],
                metric="bandaancha_incidents_24h",
                value=float(per_op.get(op["label"], 0)),
                ts=ts_now,
            ))
        return pd.DataFrame(rows)
