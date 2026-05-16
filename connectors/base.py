"""
Clase base para conectores. Todos los conectores devuelven un DataFrame
con el COMMON_SCHEMA definido en config/settings.py.
"""
from abc import ABC, abstractmethod
from datetime import datetime, timezone
import logging
import pandas as pd
import requests
from typing import List, Dict, Any

logger = logging.getLogger(__name__)


class BaseConnector(ABC):
    """Interfaz común. Implementa fetch() en cada subclase."""

    source_name: str = "base"
    timeout: int = 30

    def __init__(self, asns: List[Dict[str, Any]]):
        self.asns = asns  # lista de dicts {asn, name, label}

    @abstractmethod
    def fetch(self) -> pd.DataFrame:
        """Debe devolver un DataFrame con COMMON_SCHEMA."""
        ...

    def _empty_df(self) -> pd.DataFrame:
        from config.settings import COMMON_SCHEMA
        return pd.DataFrame(columns=COMMON_SCHEMA)

    def _make_row(self, asn: int, operator: str, metric: str,
                  value: float, ts: datetime = None) -> Dict[str, Any]:
        return {
            "timestamp": ts or datetime.now(timezone.utc),
            "asn": asn,
            "operator": operator,
            "source": self.source_name,
            "metric": metric,
            "value": float(value),
            "baseline": None,
        }

    def _get(self, url: str, headers: dict = None, params: dict = None) -> dict:
        """GET con manejo básico de errores."""
        try:
            r = requests.get(url, headers=headers, params=params, timeout=self.timeout)
            r.raise_for_status()
            return r.json()
        except Exception as e:
            logger.warning(f"[{self.source_name}] error fetching {url}: {e}")
            return {}
