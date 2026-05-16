"""
Modelo de operador (ISP).

Centraliza toda la información de cada operador español:
  - identificación (ASN, label, nombre legal)
  - segmentos de mercado (fijo, móvil, empresa)
  - probes Atlas pre-configurados
  - DNS recursivos públicos (para connectors.probe)
  - keywords sociales (para connectors.social)
  - peso regulatorio (cuota de mercado aproximada)

Este modelo es la fuente única de verdad. Los connectors leen de aquí
en lugar de tener listas duplicadas.
"""
from dataclasses import dataclass, field
from typing import List, Dict, Optional


@dataclass
class ISP:
    asn: int
    label: str                  # identificador corto: 'movistar', 'orange'...
    legal_name: str
    market_share: float         # 0.0-1.0 (aprox., para ponderar incidentes)
    segments: List[str] = field(default_factory=list)   # 'fija', 'movil', 'empresa'
    dns_resolvers: List[str] = field(default_factory=list)
    atlas_ping_msm_id: Optional[int] = None
    atlas_dns_msm_id: Optional[int] = None
    social_keywords: List[str] = field(default_factory=list)
    bandaancha_aliases: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        """Compatibilidad con el formato anterior (dict)."""
        return {"asn": self.asn, "name": self.legal_name, "label": self.label}


SPANISH_ISPS = [
    ISP(
        asn=3352, label="movistar",
        legal_name="Telefónica de España",
        market_share=0.31,
        segments=["fija", "movil", "empresa"],
        dns_resolvers=["80.58.61.250", "80.58.61.254"],
        social_keywords=[
            "movistar caido", "movistar caído",
            "sin cobertura movistar", "movistar no funciona",
        ],
        bandaancha_aliases=["movistar", "telefónica", "telefonica", "o2"],
    ),
    ISP(
        asn=12479, label="orange",
        legal_name="Orange Espagne",
        market_share=0.25,
        segments=["fija", "movil", "empresa"],
        dns_resolvers=["62.36.225.150", "62.37.228.20"],
        social_keywords=[
            "orange caido", "orange caído", "sin cobertura orange",
        ],
        bandaancha_aliases=["orange", "jazztel", "simyo"],
    ),
    ISP(
        asn=12715, label="masmovil",
        legal_name="Jazz Telecom (MásMóvil)",
        market_share=0.18,
        segments=["fija", "movil", "empresa"],
        dns_resolvers=["217.76.128.4", "217.76.129.4"],
        social_keywords=[
            "masmovil caido", "yoigo caido", "masmovil no va",
        ],
        bandaancha_aliases=["másmóvil", "masmovil", "yoigo", "másorange"],
    ),
    ISP(
        asn=6739, label="vodafone",
        legal_name="Vodafone Spain",
        market_share=0.16,
        segments=["fija", "movil", "empresa"],
        dns_resolvers=["212.166.132.66", "212.73.32.67"],
        social_keywords=[
            "vodafone caido", "vodafone caído", "sin cobertura vodafone",
        ],
        bandaancha_aliases=["vodafone", "lowi", "finetwork"],
    ),
    ISP(
        asn=35699, label="digi",
        legal_name="Digi Spain Telecom",
        market_share=0.09,
        segments=["fija", "movil"],
        dns_resolvers=["188.165.20.45"],
        social_keywords=[
            "digi caido", "digi caído", "sin cobertura digi",
        ],
        bandaancha_aliases=["digi", "digimobil"],
    ),
    ISP(
        asn=16338, label="euskaltel",
        legal_name="Euskaltel",
        market_share=0.01,
        segments=["fija", "movil"],
        dns_resolvers=[],
        social_keywords=["euskaltel caido", "euskaltel caído"],
        bandaancha_aliases=["euskaltel"],
    ),
]


def get_isp(label: str) -> Optional[ISP]:
    return next((i for i in SPANISH_ISPS if i.label == label), None)


def get_isp_by_asn(asn: int) -> Optional[ISP]:
    return next((i for i in SPANISH_ISPS if i.asn == asn), None)


def as_legacy_dicts() -> List[dict]:
    """Lista de dicts para compatibilidad con connectors actuales."""
    return [i.to_dict() for i in SPANISH_ISPS]
