"""
Motor de correlación de incidentes.

Convierte ALERTAS (eventos puntuales por regla) en INCIDENTES
(eventos consolidados de negocio, con identidad estable y ciclo de vida).

Modelo de incidente:
  - ID estable: INC-YYYYMMDD-NNNN
  - Operador afectado
  - Estado: opened -> confirmed -> resolved
  - Confianza: 0..100 (suma ponderada de fuentes confirmando)
  - Reglas que han disparado en su ventana
  - Inicio, última actualización, fin (si resuelto)

Reglas de correlación:
  - Una alerta abre un incidente para (operador) si no hay uno abierto.
  - Alertas posteriores del mismo operador en ventana CORRELATION_WINDOW
    se acumulan al mismo incidente.
  - Un incidente sube a 'confirmed' al alcanzar CONFIRMATION_SCORE.
  - Un incidente se cierra si no hay alertas nuevas en RESOLUTION_GAP.

Pesos por fuente (fiabilidad regulatoria; suman al score de confianza):
  - Pulse:              30
  - IODA:               25
  - RIPE Atlas:         25
  - RIPEstat (BGP):     20
  - calidadtelecos:     20  (datos propios CNMC, alta confianza)
  - Cloudflare Radar:   15
  - Probes DNS/HTTP:    10
  - bandaancha RSS:      5
  - Social:              3
"""
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone, timedelta
from typing import List, Set, Optional
import uuid
import pandas as pd

CORRELATION_WINDOW_MIN = 30      # alertas en esta ventana al mismo INC
CONFIRMATION_SCORE     = 50      # umbral para pasar de opened a confirmed
RESOLUTION_GAP_MIN     = 60      # sin alertas en X min => resolved

SOURCE_WEIGHTS = {
    "pulse":          30,
    "ioda":           25,
    "ripe_atlas":     25,
    "ripe":           20,    # RIPEstat (BGP)
    "calidadtelecos": 20,
    "cloudflare":     15,
    "probe":          10,
    "bandaancha":      5,
    "social":          3,
}


@dataclass
class Incident:
    id: str
    operator: str
    asn: int
    opened_at: datetime
    updated_at: datetime
    state: str = "opened"           # opened | confirmed | resolved
    confidence: int = 0
    sources_confirming: Set[str] = field(default_factory=set)
    rules_fired: Set[str] = field(default_factory=set)
    closed_at: Optional[datetime] = None

    def add_alert(self, alert: dict) -> None:
        """Acumula una alerta al incidente actualizando estado y confianza."""
        sources = (alert.get("sources") or "").split(",")
        for s in sources:
            s = s.strip()
            if s and s not in self.sources_confirming:
                self.sources_confirming.add(s)
                self.confidence += SOURCE_WEIGHTS.get(s, 0)
        # Capamos a 100
        self.confidence = min(100, self.confidence)

        rules = (alert.get("rules") or "").split(",")
        for r in rules:
            r = r.strip()
            if r:
                self.rules_fired.add(r)

        self.updated_at = alert.get("timestamp") or datetime.now(timezone.utc)
        if self.state == "opened" and self.confidence >= CONFIRMATION_SCORE:
            self.state = "confirmed"

    def to_row(self) -> dict:
        return {
            "id": self.id,
            "operator": self.operator,
            "asn": self.asn,
            "opened_at": self.opened_at,
            "updated_at": self.updated_at,
            "closed_at": self.closed_at,
            "state": self.state,
            "confidence": self.confidence,
            "sources_confirming": ",".join(sorted(self.sources_confirming)),
            "rules_fired": ",".join(sorted(self.rules_fired)),
        }


def _generate_id(opened_at: datetime) -> str:
    return f"INC-{opened_at.strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"


def correlate(new_alerts: pd.DataFrame,
              open_incidents: pd.DataFrame) -> dict:
    """
    Procesa alertas nuevas y las correlaciona con incidentes abiertos.

    Args:
        new_alerts: alertas generadas en este ciclo
        open_incidents: DataFrame de incidentes en estado opened/confirmed

    Returns:
        dict con:
          - 'new': incidentes recién creados
          - 'updated': incidentes actualizados
          - 'resolved': IDs de incidentes cerrados por gap

    El llamante debe persistir cambios en BD.
    """
    now = datetime.now(timezone.utc)

    # Reconstruir incidentes abiertos desde el DataFrame
    incidents_by_op = {}
    for _, r in open_incidents.iterrows():
        inc = Incident(
            id=r["id"], operator=r["operator"], asn=int(r["asn"]),
            opened_at=r["opened_at"], updated_at=r["updated_at"],
            state=r["state"], confidence=int(r["confidence"]),
            sources_confirming=set((r["sources_confirming"] or "").split(","))
                if r["sources_confirming"] else set(),
            rules_fired=set((r["rules_fired"] or "").split(","))
                if r["rules_fired"] else set(),
        )
        incidents_by_op[r["operator"]] = inc

    new_list, updated_list = [], []

    if new_alerts is not None and not new_alerts.empty:
        for _, alert in new_alerts.iterrows():
            op = alert["operator"]
            # Ignorar "operadores" externos como _external_google
            if op.startswith("_external"):
                continue

            existing = incidents_by_op.get(op)
            if existing is None:
                # Crear nuevo incidente
                opened = alert.get("timestamp") or now
                inc = Incident(
                    id=_generate_id(opened),
                    operator=op,
                    asn=int(alert.get("asn") or 0),
                    opened_at=opened,
                    updated_at=opened,
                )
                inc.add_alert(alert.to_dict())
                incidents_by_op[op] = inc
                new_list.append(inc)
            else:
                # Verificar si esta dentro de la ventana de correlacion
                gap = (now - existing.updated_at).total_seconds() / 60
                if gap > CORRELATION_WINDOW_MIN:
                    # Fuera de ventana -> abrir incidente nuevo, el anterior
                    # se cerrará por la regla de gap más abajo
                    opened = alert.get("timestamp") or now
                    inc = Incident(
                        id=_generate_id(opened),
                        operator=op,
                        asn=int(alert.get("asn") or 0),
                        opened_at=opened,
                        updated_at=opened,
                    )
                    inc.add_alert(alert.to_dict())
                    incidents_by_op[op] = inc
                    new_list.append(inc)
                else:
                    existing.add_alert(alert.to_dict())
                    if existing not in updated_list:
                        updated_list.append(existing)

    # Aplicar regla de resolución por gap
    resolved_ids = []
    for op, inc in list(incidents_by_op.items()):
        if inc in new_list:
            continue
        gap_min = (now - inc.updated_at).total_seconds() / 60
        if gap_min >= RESOLUTION_GAP_MIN and inc.state != "resolved":
            inc.state = "resolved"
            inc.closed_at = now
            resolved_ids.append(inc.id)
            if inc not in updated_list:
                updated_list.append(inc)

    return {
        "new": new_list,
        "updated": updated_list,
        "resolved_ids": resolved_ids,
    }
