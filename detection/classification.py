"""
Clasificación y explicación de incidentes.

Tres funciones puras (sin estado, sin I/O) que enriquecen un incidente:

  classify_severity(inc, isp)  -> 'critical' | 'relevant' | 'noise'
  classify_type(inc)           -> 'caida_total' | 'degradacion_dns' |
                                   'problema_bgp' | 'degradacion_calidad' |
                                   'caida_parcial' | 'indeterminado'
  explain(inc, isp)            -> texto explicativo en castellano

Se llaman al renderizar el dashboard y al construir el cuerpo del aviso
de Teams. NO modifican el incidente persistido (la clasificación es
derivable: si cambian los pesos o las reglas, basta reclasificar).
"""
from datetime import datetime, timezone
from typing import Optional, Set


# --- SEVERIDAD ---------------------------------------------------------

# Umbrales de severidad combinando confianza y cuota de mercado.
# La idea: un confirmed en un operador grande es crítico; un opened en
# operador pequeño es ruido a vigilar.
SEVERITY_RULES = [
    # (descripcion, condicion -> severity)
    ("Confirmed + cuota >= 10%",
     lambda c, m, s: s == "confirmed" and m >= 0.10, "critical"),
    ("Confirmed + cuota < 10%",
     lambda c, m, s: s == "confirmed" and m < 0.10, "relevant"),
    ("Opened + confianza >= 70",
     lambda c, m, s: s == "opened" and c >= 70, "relevant"),
    ("Opened + confianza < 30",
     lambda c, m, s: s == "opened" and c < 30, "noise"),
    ("Resto",
     lambda c, m, s: True, "relevant"),
]


def classify_severity(confidence: int, market_share: float,
                      state: str) -> str:
    """Devuelve 'critical' | 'relevant' | 'noise'."""
    for _, cond, sev in SEVERITY_RULES:
        if cond(confidence, market_share, state):
            return sev
    return "relevant"


def severity_emoji(sev: str) -> str:
    return {"critical": "🔴", "relevant": "🟡", "noise": "⚪"}.get(sev, "⚪")


# --- TIPOLOGIA ---------------------------------------------------------

# Patrones de detección en las reglas y fuentes para inferir tipo.
def classify_type(sources: Set[str], rules: Set[str]) -> str:
    """Clasifica el tipo de incidente a partir de las pistas disponibles."""
    rules_lower = " ".join(rules).lower()
    sources = set(sources)

    # BGP: anuncios de prefijos caen
    if "ripe" in sources and "prefix_drop" in rules_lower:
        return "problema_bgp"

    # DNS: predominan probes DNS sin caída de red
    has_dns = any("dns" in r for r in rules) or any(
        "failure_rate" in r and "calidadtelecos" not in r for r in rules
    )
    has_network = ("pulse" in sources or "ripe_atlas" in sources
                   or "ioda" in sources)
    if has_dns and not has_network:
        return "degradacion_dns"

    # Caída total: convergencia de fuentes de red
    network_sources = {"pulse", "ripe_atlas", "ioda", "ripe"}
    if len(sources & network_sources) >= 2:
        return "caida_total"

    # Degradación de calidad: solo calidadtelecos o solo probes
    if sources <= {"calidadtelecos", "probe"} and sources:
        return "degradacion_calidad"

    # Caída parcial: pocas fuentes de red + soft signals
    if (sources & network_sources) and len(sources) <= 2:
        return "caida_parcial"

    return "indeterminado"


TYPE_LABELS = {
    "caida_total":         "Caída de red",
    "degradacion_dns":     "Degradación DNS",
    "problema_bgp":        "Anomalía BGP",
    "degradacion_calidad": "Degradación de calidad",
    "caida_parcial":       "Caída parcial",
    "indeterminado":       "Anomalía indeterminada",
}


# --- EXPLICABILIDAD ----------------------------------------------------

SOURCE_HUMAN_NAMES = {
    "pulse":          "Internet Society Pulse",
    "ioda":           "IODA (Georgia Tech)",
    "ripe_atlas":     "RIPE Atlas",
    "ripe":           "RIPEstat (BGP)",
    "calidadtelecos": "CalidadTelecos (CNMC)",
    "cloudflare":     "Cloudflare Radar",
    "probe":          "sondas DNS/HTTP propias",
    "bandaancha":     "bandaancha.eu",
    "social":         "menciones en Bluesky",
}


def _format_duration(start: datetime, end: Optional[datetime]) -> str:
    end = end or datetime.now(timezone.utc)
    minutes = (end - start).total_seconds() / 60
    if minutes < 60:
        return f"{int(minutes)} min"
    hours = minutes / 60
    if hours < 24:
        return f"{hours:.1f} h"
    return f"{hours/24:.1f} días"


def explain(operator: str,
            legal_name: str,
            state: str,
            confidence: int,
            sources: Set[str],
            rules: Set[str],
            opened_at: datetime,
            updated_at: datetime,
            closed_at: Optional[datetime] = None,
            severity: Optional[str] = None,
            inc_type: Optional[str] = None) -> str:
    """
    Genera un párrafo en castellano describiendo el incidente.
    Pensado para mostrarse en dashboard, copiarse a Teams o usarse
    como semilla de un informe regulatorio.
    """
    if severity is None:
        severity = "relevant"
    if inc_type is None:
        inc_type = classify_type(sources, rules)
    type_label = TYPE_LABELS.get(inc_type, "Anomalía")

    duration = _format_duration(opened_at, closed_at)

    # Fuentes en lenguaje humano
    human_sources = [SOURCE_HUMAN_NAMES.get(s, s) for s in sorted(sources)
                     if s]
    if len(human_sources) == 0:
        sources_text = "sin fuentes confirmando todavía"
    elif len(human_sources) == 1:
        sources_text = f"confirmado por {human_sources[0]}"
    elif len(human_sources) == 2:
        sources_text = f"confirmado por {human_sources[0]} y {human_sources[1]}"
    else:
        sources_text = ("confirmado por "
                        + ", ".join(human_sources[:-1])
                        + f" y {human_sources[-1]}")

    # Estado en lenguaje humano
    state_text = {
        "opened":    "en análisis",
        "confirmed": "confirmado",
        "resolved":  "resuelto",
    }.get(state, state)

    # Construcción del párrafo
    is_resolved = state == "resolved"
    verb_tiempo = "duró" if is_resolved else "lleva"

    text = (
        f"{type_label} en {legal_name} ({operator}), {state_text}. "
        f"Detectado hace {duration} y {sources_text}. "
        f"Confianza del sistema: {confidence}%."
    )

    if is_resolved:
        text = (
            f"{type_label} en {legal_name} ({operator}), resuelto. "
            f"El incidente {verb_tiempo} {duration}. "
            f"Fue {sources_text}. "
            f"Confianza final: {confidence}%."
        )

    return text


def classify_and_explain(incident_row: dict,
                         market_share: float = 0.0,
                         legal_name: Optional[str] = None) -> dict:
    """
    Atajo: dado un incident_row (dict desde DataFrame), devuelve
    {severity, severity_emoji, type, type_label, explanation}.

    incident_row debe tener: operator, state, confidence,
    sources_confirming (CSV), rules_fired (CSV), opened_at, updated_at,
    closed_at (opcional).
    """
    sources = {s.strip() for s in (incident_row.get("sources_confirming") or "").split(",") if s.strip()}
    rules = {r.strip() for r in (incident_row.get("rules_fired") or "").split(",") if r.strip()}
    state = incident_row.get("state", "opened")
    confidence = int(incident_row.get("confidence", 0) or 0)

    sev = classify_severity(confidence, market_share, state)
    typ = classify_type(sources, rules)

    expl = explain(
        operator=incident_row.get("operator", "?"),
        legal_name=legal_name or incident_row.get("operator", "?"),
        state=state,
        confidence=confidence,
        sources=sources,
        rules=rules,
        opened_at=incident_row.get("opened_at") or datetime.now(timezone.utc),
        updated_at=incident_row.get("updated_at") or datetime.now(timezone.utc),
        closed_at=incident_row.get("closed_at"),
        severity=sev,
        inc_type=typ,
    )

    return {
        "severity":       sev,
        "severity_emoji": severity_emoji(sev),
        "type":           typ,
        "type_label":     TYPE_LABELS.get(typ, "Anomalía"),
        "explanation":    expl,
    }
