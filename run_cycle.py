"""
Orquestador con la lógica de detección revisada.

Jerarquía de señales (de mayor a menor fiabilidad):
  1. Pulse shutdown activo                -> ALERTA INMEDIATA
  2. Pulse netloss > 20% x3               -> ALERTA INMEDIATA
  3. IODA event score >= 200              -> ALERTA INMEDIATA
  4. RIPE Atlas ping loss > 50% x2        -> ALERTA INMEDIATA
  5. RIPEstat prefijos -15%               -> ALERTA INMEDIATA
  6. calidadtelecos failure >= 30% x2     -> ALERTA INMEDIATA (CNMC)
  7. Cloudflare estacional + 10min        -> ALERTA si confirma con otra
  8. Probes DNS/HTTP + 10min              -> ALERTA si confirma con otra
  9. calidadtelecos latencia + 10min      -> ALERTA si confirma con otra
 10. bandaancha RSS + 10min               -> ALERTA si confirma con otra
 11. Señal social Bluesky                 -> Solo contexto

Persistencia + meta-monitorización + tabla de alertas auditables.
"""
import logging
import concurrent.futures as cf
from datetime import datetime, timezone, timedelta
import pandas as pd

from config.settings import SPANISH_ASNS
from connectors.cloudflare_radar import CloudflareRadarConnector
from connectors.pulse import PulseConnector
from connectors.ripestat import RIPEStatConnector
from connectors.ripe_atlas import RipeAtlasConnector
from connectors.social import SocialConnector
from connectors.bandaancha import BandaAnchaConnector
from connectors.ioda import IodaConnector
from connectors.calidadtelecos import CalidadTelecosConnector
from connectors.probe import ProbeConnector

from detection.seasonal import compute_seasonal_baseline, detect_seasonal_anomalies
from detection.bgp_rule import detect_bgp_prefix_drop
from detection.pulse_rule import detect_pulse_netloss, detect_pulse_shutdown
from detection.atlas_rule import detect_atlas_ping_loss
from detection.ioda_rule import detect_ioda_event
from detection.calidadtelecos_rule import detect_calidadtelecos_failure
from detection.persistence import (
    require_persistence, require_persistence_seasonal
)
from detection.zscore import compute_baseline, detect_anomalies
from detection.meta_health import assess_source_health, overall_health

from storage.db import (
    append_observations, load_history, load_recent,
    append_alerts, load_alerts,
    load_open_incidents, upsert_incidents,
)
from detection.incidents import correlate
from notifications import notify

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
log = logging.getLogger("run_cycle")


def run_connectors() -> pd.DataFrame:
    connectors = [
        CloudflareRadarConnector(SPANISH_ASNS),
        PulseConnector(SPANISH_ASNS),
        RIPEStatConnector(SPANISH_ASNS),
        RipeAtlasConnector(SPANISH_ASNS, mode="scheduled"),
        SocialConnector(SPANISH_ASNS),
        BandaAnchaConnector(SPANISH_ASNS),
        IodaConnector(SPANISH_ASNS),
        CalidadTelecosConnector(SPANISH_ASNS),
        ProbeConnector(SPANISH_ASNS),
    ]
    frames = []
    with cf.ThreadPoolExecutor(max_workers=len(connectors)) as pool:
        futures = {pool.submit(c.fetch): c.source_name for c in connectors}
        for fut in cf.as_completed(futures):
            name = futures[fut]
            try:
                df = fut.result()
                log.info(f"[{name}] {len(df)} filas")
                frames.append(df)
            except Exception as e:
                log.error(f"[{name}] fallo: {e}")
    return pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()


def detect_outages(history: pd.DataFrame, recent: pd.DataFrame) -> dict:
    """
    Devuelve dict con dos listas:
      - 'hard': alertas inmediatas (reglas deterministas, 1 sola fuente basta)
      - 'soft': anomalias estadisticas que requieren confirmacion cruzada
    """
    # --- Reglas duras ---
    pulse_shutdown = detect_pulse_shutdown(recent)
    pulse_netloss  = detect_pulse_netloss(history)
    bgp_drop       = detect_bgp_prefix_drop(history)
    atlas_loss     = detect_atlas_ping_loss(history)
    ioda_event     = detect_ioda_event(history)
    ct_failure     = detect_calidadtelecos_failure(history)

    hard_frames = [df for df in [pulse_shutdown, pulse_netloss, bgp_drop,
                                  atlas_loss, ioda_event, ct_failure]
                   if not df.empty]
    hard = pd.concat(hard_frames, ignore_index=True) if hard_frames \
        else pd.DataFrame()

    # --- Cloudflare estacional (con baseline horario/semanal) ---
    # Excluir los ultimos 90 min del baseline para que si hay una caida
    # en curso, no se incorpore como referencia "normal".
    cutoff_baseline = datetime.now(timezone.utc) - timedelta(minutes=90)
    history_for_baseline = history[history["timestamp"] < cutoff_baseline]

    cf_hist = history_for_baseline[history_for_baseline["source"] == "cloudflare"]
    cf_now  = recent[recent["source"] == "cloudflare"]
    seasonal_base = compute_seasonal_baseline(cf_hist, window_days=28)
    cf_anom = detect_seasonal_anomalies(cf_now, seasonal_base)

    # --- Probes, calidadtelecos y bandaancha: z-score normal sobre 14 dias ---
    other_sources = ["probe", "calidadtelecos", "bandaancha"]
    other_hist = history_for_baseline[
        history_for_baseline["source"].isin(other_sources)
    ]
    other_now  = recent[recent["source"].isin(other_sources)]
    base_other = compute_baseline(other_hist, window_days=14)
    other_anom = detect_anomalies(other_now, base_other, z_threshold=2.5)

    # --- Filtro de persistencia para las blandas ---
    # Una anomalia aislada no cuenta; tiene que sostenerse al menos
    # SOFT_MIN_DURATION_MINUTES con SOFT_MIN_OBSERVATIONS observaciones anomalas.
    # Para evaluar persistencia necesitamos una ventana algo mayor
    # que `recent` (10m). Tomamos los ultimos 20 min del historico.
    from config.settings import (
        SOFT_MIN_DURATION_MINUTES, SOFT_MIN_OBSERVATIONS
    )
    persistence_window = history[
        history["timestamp"] >= (
            datetime.now(timezone.utc) - timedelta(minutes=20)
        )
    ]

    if not cf_anom.empty:
        cf_anom = require_persistence_seasonal(
            cf_anom,
            persistence_window[persistence_window["source"] == "cloudflare"],
            seasonal_base,
            z_threshold=4.0,
            min_duration_minutes=SOFT_MIN_DURATION_MINUTES,
            min_observations=SOFT_MIN_OBSERVATIONS,
        )
    if not other_anom.empty:
        other_anom = require_persistence(
            other_anom,
            persistence_window[persistence_window["source"].isin(other_sources)],
            base_other,
            z_threshold=2.5,
            min_duration_minutes=SOFT_MIN_DURATION_MINUTES,
            min_observations=SOFT_MIN_OBSERVATIONS,
        )

    soft_frames = [df for df in [cf_anom, other_anom] if not df.empty]
    soft = pd.concat(soft_frames, ignore_index=True) if soft_frames \
        else pd.DataFrame()

    return {"hard": hard, "soft": soft}


def confirm_soft(soft: pd.DataFrame, hard: pd.DataFrame) -> pd.DataFrame:
    """
    Una anomalia blanda solo se confirma si:
      a) hay >=2 fuentes blandas distintas para el mismo operador, o
      b) hay una senal dura para el mismo operador (refuerzo).
    """
    if soft.empty:
        return pd.DataFrame()

    by_op = soft.groupby("operator")["source"].nunique()
    multi_source = set(by_op[by_op >= 2].index)
    hard_ops = set(hard["operator"]) if not hard.empty else set()

    confirmed_ops = multi_source | hard_ops
    return soft[soft["operator"].isin(confirmed_ops)]


def alert(hard: pd.DataFrame, soft_confirmed: pd.DataFrame,
          monitor_reliable: bool = True) -> None:
    """Stub: sustituir por integracion con Teams/email CNMC."""
    suffix = "" if monitor_reliable else " [MONITOR DEGRADADO]"
    if not hard.empty:
        for op, g in hard.groupby("operator"):
            rules = g["rule"].unique().tolist() if "rule" in g.columns else []
            log.critical(f"CAIDA CONFIRMADA{suffix}: {op} | reglas={rules}")
    if not soft_confirmed.empty:
        for op, g in soft_confirmed.groupby("operator"):
            log.warning(f"Posible caida{suffix} (anomalia estadistica): {op} | "
                        f"fuentes={g['source'].unique().tolist()}")


def main():
    log.info("Iniciando ciclo")
    obs = run_connectors()
    n = append_observations(obs)
    log.info(f"Persistidas {n} observaciones")

    history = load_history(days=30)
    recent  = load_recent(minutes=10)

    # --- Meta-monitorización ---
    health_window = load_recent(minutes=60)
    src_health = assess_source_health(health_window)
    summary = overall_health(src_health)
    log.info(f"Salud del monitor: {summary['verdict']} score={summary['score']} "
             f"ok={summary['ok']} stale={summary['stale']} down={summary['down']}")
    stale_or_down = src_health[src_health["status"] != "OK"]
    if not stale_or_down.empty:
        for _, r in stale_or_down.iterrows():
            log.warning(f"  Fuente {r['source']}: {r['status']} "
                        f"(age={r['age_minutes']}min, n={r['n_observations']})")
    # Si la salud es UNRELIABLE, etiquetamos las alertas como sospechosas
    monitor_reliable = summary["verdict"] != "UNRELIABLE"

    # --- Detección ---
    result = detect_outages(history, recent)
    log.info(f"Senales duras: {len(result['hard'])} | blandas: {len(result['soft'])}")

    soft_confirmed = confirm_soft(result["soft"], result["hard"])
    if not soft_confirmed.empty:
        log.info(f"Soft signals confirmadas para "
                 f"{soft_confirmed['operator'].nunique()} operador(es)")

    # Stub de log (siempre, para tener registro humano-legible)
    alert(result["hard"], soft_confirmed, monitor_reliable=monitor_reliable)

    # Persistencia + notificación Teams (opt-in via TEAMS_WEBHOOK_URL)
    recent_alerts_df = load_alerts(days=1)
    alerts_to_save = notify(
        result["hard"], soft_confirmed,
        monitor_ok=monitor_reliable,
        recent_alerts=recent_alerts_df,
    )
    if not alerts_to_save.empty:
        n_alerts = append_alerts(alerts_to_save)
        log.info(f"Persistidas {n_alerts} alertas en BD")

    # --- Correlación de incidentes ---
    # Las alertas se agregan en INCIDENTES con ID estable, ciclo de vida
    # (opened/confirmed/resolved) y score de confianza ponderado por fuente.
    open_inc_df = load_open_incidents()
    correlation = correlate(alerts_to_save, open_inc_df)
    all_changes = correlation["new"] + correlation["updated"]
    if all_changes:
        upsert_incidents(all_changes)
        for inc in correlation["new"]:
            log.warning(f"INCIDENTE ABIERTO {inc.id} | "
                        f"{inc.operator} | confianza={inc.confidence}")
        for inc in correlation["updated"]:
            if inc.state == "resolved":
                log.info(f"INCIDENTE RESUELTO {inc.id} | {inc.operator}")
            elif inc.state == "confirmed":
                log.warning(f"INCIDENTE CONFIRMADO {inc.id} | "
                            f"{inc.operator} | confianza={inc.confidence} "
                            f"| fuentes={inc.sources_confirming}")


if __name__ == "__main__":
    main()
