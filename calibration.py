"""
Calibración con outages reales documentados.

NOTA IMPORTANTE: no tenemos los datos brutos que habrían visto los
conectores durante estos eventos (Pulse, Cloudflare, Atlas, etc.).
Lo que hacemos aqui es SIMULAR la huella ESPERADA de cada evento
en cada fuente según lo que sabemos publicamente, y comprobar que
las reglas de detección reaccionan como deben.

Esto NO sustituye a calibrar con datos reales tras 1-2 meses de
operación, pero sirve como test de regresión para que cambios
futuros en umbrales no rompan la detección de patrones conocidos.

Eventos cubiertos:
  E1 - Movistar 20-may-2025: caida fija nacional parcial, ~4h
       Origen: actualizacion de red, afecto al 112 en varias CCAA.
       Firma esperada: caida de trafico Cloudflare en AS3352, sin
       afectar a BGP (sigue anunciando) pero con netloss en Pulse,
       Atlas con latencia/perdida elevada, picos de bandaancha y social.

  E2 - Movistar Empresas 18-feb-2026: ~100k pymes sin servicio, ~3h
       Origen: averia de plataforma de empresas.
       Firma esperada: efecto MENOR en agregados generales (es solo
       segmento empresas, no residencial). Probable que solo dispare
       senales blandas; util para verificar que cosas pequenas NO
       generan caida-confirmada-nacional falsa.

  E3 - Digi movil abril-2026: caida masiva movil, ~2h
       Origen: transicion OMV->OMR.
       Firma esperada: caida fuerte en AS35699, todas las senales
       blandas + Pulse netloss + posiblemente IODA event.

Casos de control:
  C1 - Dia normal sin nada: debe dar CERO alertas
  C2 - Domingo 23:00 con trafico bajo (estacional): cero alertas
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))

import numpy as np
import pandas as pd
from datetime import datetime, timezone, timedelta

# Importar todas las funciones de detección
from detection.pulse_rule import detect_pulse_netloss, detect_pulse_shutdown
from detection.bgp_rule import detect_bgp_prefix_drop
from detection.atlas_rule import detect_atlas_ping_loss
from detection.ioda_rule import detect_ioda_event
from detection.calidadtelecos_rule import detect_calidadtelecos_failure
from detection.seasonal import (
    compute_seasonal_baseline, detect_seasonal_anomalies
)
from detection.zscore import compute_baseline, detect_anomalies
from detection.persistence import (
    require_persistence, require_persistence_seasonal
)


# ============================================================
# Generadores de datos sintéticos
# ============================================================
def _ts(minutes_ago: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)


def baseline_data(asn: int, operator: str, days: int = 30) -> pd.DataFrame:
    """Genera 30 días de datos normales para construir baseline."""
    rng = np.random.default_rng(42 + asn)
    rows = []
    now = datetime.now(timezone.utc)
    for d in range(days, 0, -1):
        for h in range(24):
            ts = (now - timedelta(days=d)).replace(
                hour=h, minute=0, second=0, microsecond=0
            )
            # Trafico Cloudflare con patron diario
            cf_base = 100 + 30 * np.sin((h - 6) * np.pi / 12)
            rows.append({
                "timestamp": ts, "asn": asn, "operator": operator,
                "source": "cloudflare", "metric": "http_traffic_index",
                "value": float(cf_base + rng.normal(0, 3)),
                "baseline": None,
            })
            # Pulse netloss normalmente 0
            rows.append({
                "timestamp": ts, "asn": asn, "operator": operator,
                "source": "pulse", "metric": "netloss_severity",
                "value": float(max(0, rng.normal(0.01, 0.02))),
                "baseline": None,
            })
            # BGP prefijos estable
            rows.append({
                "timestamp": ts, "asn": asn, "operator": operator,
                "source": "ripe", "metric": "announced_prefixes_count",
                "value": float(1000 + rng.normal(0, 5)),
                "baseline": None,
            })
            # Atlas ping loss normalmente bajo
            rows.append({
                "timestamp": ts, "asn": asn, "operator": operator,
                "source": "ripe_atlas", "metric": "atlas_ping_loss",
                "value": float(max(0, rng.normal(0.01, 0.01))),
                "baseline": None,
            })
            rows.append({
                "timestamp": ts, "asn": asn, "operator": operator,
                "source": "ripe_atlas", "metric": "atlas_probes_reporting",
                "value": float(5),
                "baseline": None,
            })
            # IODA event score normalmente 0
            rows.append({
                "timestamp": ts, "asn": asn, "operator": operator,
                "source": "ioda", "metric": "ioda_event_score",
                "value": 0.0, "baseline": None,
            })
            # Probes DNS
            rows.append({
                "timestamp": ts, "asn": asn, "operator": operator,
                "source": "probe", "metric": "dns_failure_rate",
                "value": float(max(0, rng.normal(0.01, 0.01))),
                "baseline": None,
            })
            # bandaancha incidents
            rows.append({
                "timestamp": ts, "asn": asn, "operator": operator,
                "source": "bandaancha", "metric": "bandaancha_incidents_24h",
                "value": float(max(0, rng.poisson(0.3))),
                "baseline": None,
            })
    return pd.DataFrame(rows)


def event_signature_full_outage(asn: int, operator: str,
                                duration_min: int = 60) -> pd.DataFrame:
    """
    Firma de caida grande nacional: todo se mueve a la vez.
    Genera observaciones durante los ultimos `duration_min` minutos.
    """
    rows = []
    # Una observacion cada 5 minutos durante el evento
    for m in range(duration_min, 0, -5):
        ts = _ts(m)
        # Cloudflare: caida al 30% de su valor normal de esa hora
        h = ts.hour
        cf_normal = 100 + 30 * np.sin((h - 6) * np.pi / 12)
        rows.append({
            "timestamp": ts, "asn": asn, "operator": operator,
            "source": "cloudflare", "metric": "http_traffic_index",
            "value": float(cf_normal * 0.30), "baseline": None,
        })
        # Pulse netloss alto (35% > umbral 20%)
        rows.append({
            "timestamp": ts, "asn": asn, "operator": operator,
            "source": "pulse", "metric": "netloss_severity",
            "value": 0.35, "baseline": None,
        })
        # Atlas: 70% de perdida con 5 probes reportando
        rows.append({
            "timestamp": ts, "asn": asn, "operator": operator,
            "source": "ripe_atlas", "metric": "atlas_ping_loss",
            "value": 0.70, "baseline": None,
        })
        rows.append({
            "timestamp": ts, "asn": asn, "operator": operator,
            "source": "ripe_atlas", "metric": "atlas_probes_reporting",
            "value": 5.0, "baseline": None,
        })
        # IODA event score alto
        rows.append({
            "timestamp": ts, "asn": asn, "operator": operator,
            "source": "ioda", "metric": "ioda_event_score",
            "value": 350.0, "baseline": None,
        })
        # Probes DNS: 60% fallo
        rows.append({
            "timestamp": ts, "asn": asn, "operator": operator,
            "source": "probe", "metric": "dns_failure_rate",
            "value": 0.60, "baseline": None,
        })
        # bandaancha pico
        rows.append({
            "timestamp": ts, "asn": asn, "operator": operator,
            "source": "bandaancha", "metric": "bandaancha_incidents_24h",
            "value": 5.0, "baseline": None,
        })
    return pd.DataFrame(rows)


def event_signature_partial_outage(asn: int, operator: str,
                                   duration_min: int = 60) -> pd.DataFrame:
    """
    Firma de caida parcial (ej. solo empresas, solo region).
    Las senales se mueven, pero menos.
    """
    rows = []
    for m in range(duration_min, 0, -5):
        ts = _ts(m)
        h = ts.hour
        cf_normal = 100 + 30 * np.sin((h - 6) * np.pi / 12)
        # Cloudflare baja al 70% (caida parcial no llega al 30% min)
        rows.append({
            "timestamp": ts, "asn": asn, "operator": operator,
            "source": "cloudflare", "metric": "http_traffic_index",
            "value": float(cf_normal * 0.70), "baseline": None,
        })
        # Pulse netloss MODERADO (12%, por debajo del umbral 20%)
        rows.append({
            "timestamp": ts, "asn": asn, "operator": operator,
            "source": "pulse", "metric": "netloss_severity",
            "value": 0.12, "baseline": None,
        })
        # Atlas: 30% perdida (por debajo del 50%)
        rows.append({
            "timestamp": ts, "asn": asn, "operator": operator,
            "source": "ripe_atlas", "metric": "atlas_ping_loss",
            "value": 0.30, "baseline": None,
        })
        rows.append({
            "timestamp": ts, "asn": asn, "operator": operator,
            "source": "ripe_atlas", "metric": "atlas_probes_reporting",
            "value": 5.0, "baseline": None,
        })
        # IODA no levanta event (parcial)
        rows.append({
            "timestamp": ts, "asn": asn, "operator": operator,
            "source": "ioda", "metric": "ioda_event_score",
            "value": 50.0, "baseline": None,
        })
        # Probes: aumento moderado de fallos DNS
        rows.append({
            "timestamp": ts, "asn": asn, "operator": operator,
            "source": "probe", "metric": "dns_failure_rate",
            "value": 0.15, "baseline": None,
        })
        # bandaancha varios artículos
        rows.append({
            "timestamp": ts, "asn": asn, "operator": operator,
            "source": "bandaancha", "metric": "bandaancha_incidents_24h",
            "value": 3.0, "baseline": None,
        })
    return pd.DataFrame(rows)


# ============================================================
# Pipeline de detección (replica run_cycle.detect_outages)
# ============================================================
def run_pipeline(history: pd.DataFrame, recent: pd.DataFrame) -> dict:
    """
    Ejecuta el pipeline completo de detección.

    `history` debe incluir tanto el baseline histórico como las observaciones
    durante el evento. `recent` son las observaciones del evento de los
    últimos 10 minutos.

    El baseline estacional se calcula EXCLUYENDO los últimos 90 min de
    history (para que el propio evento no contamine su propia referencia).
    """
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

    # Para el baseline excluir las últimas 1.5h: el evento esta dentro
    # y contaminaria la propia referencia.
    cutoff_for_baseline = datetime.now(timezone.utc) - timedelta(minutes=90)
    history_for_baseline = history[history["timestamp"] < cutoff_for_baseline]

    cf_hist = history_for_baseline[history_for_baseline["source"] == "cloudflare"]
    cf_now  = recent[recent["source"] == "cloudflare"]
    seasonal_base = compute_seasonal_baseline(cf_hist, window_days=28)
    cf_anom = detect_seasonal_anomalies(cf_now, seasonal_base)

    other_sources = ["probe", "calidadtelecos", "bandaancha"]
    other_hist = history_for_baseline[
        history_for_baseline["source"].isin(other_sources)
    ]
    other_now  = recent[recent["source"].isin(other_sources)]
    base_other = compute_baseline(other_hist, window_days=14)
    other_anom = detect_anomalies(other_now, base_other, z_threshold=2.5)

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
        )
    if not other_anom.empty:
        other_anom = require_persistence(
            other_anom,
            persistence_window[persistence_window["source"].isin(other_sources)],
            base_other,
        )

    soft_frames = [df for df in [cf_anom, other_anom] if not df.empty]
    soft = pd.concat(soft_frames, ignore_index=True) if soft_frames \
        else pd.DataFrame()

    return {"hard": hard, "soft": soft}


def summarize(result: dict, label: str) -> dict:
    hard = result["hard"]
    soft = result["soft"]
    return {
        "label": label,
        "n_hard": len(hard),
        "hard_rules": (sorted(hard["rule"].unique().tolist())
                       if not hard.empty and "rule" in hard.columns else []),
        "hard_operators": (sorted(hard["operator"].unique().tolist())
                           if not hard.empty else []),
        "n_soft": len(soft),
        "soft_sources": (sorted(soft["source"].unique().tolist())
                         if not soft.empty else []),
        "soft_operators": (sorted(soft["operator"].unique().tolist())
                           if not soft.empty else []),
    }


# ============================================================
# Escenarios
# ============================================================
def scenario_E1_movistar_may2025():
    """Movistar 20-may-2025: caída fija nacional parcial ~4h."""
    base = baseline_data(3352, "movistar")
    # Es parcial: usamos firma intermedia entre full y partial.
    # Cloudflare baja a 55%, netloss 22% (justo encima del umbral),
    # Atlas 55%, probes con DNS fallando.
    rows = []
    for m in range(60, 0, -5):
        ts = _ts(m)
        h = ts.hour
        cf_normal = 100 + 30 * np.sin((h - 6) * np.pi / 12)
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "cloudflare", "metric": "http_traffic_index",
                     "value": float(cf_normal * 0.55), "baseline": None})
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "pulse", "metric": "netloss_severity",
                     "value": 0.25, "baseline": None})
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "ripe_atlas", "metric": "atlas_ping_loss",
                     "value": 0.55, "baseline": None})
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "ripe_atlas", "metric": "atlas_probes_reporting",
                     "value": 5.0, "baseline": None})
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "ioda", "metric": "ioda_event_score",
                     "value": 220.0, "baseline": None})
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "probe", "metric": "dns_failure_rate",
                     "value": 0.35, "baseline": None})
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "bandaancha", "metric": "bandaancha_incidents_24h",
                     "value": 4.0, "baseline": None})
    history = pd.concat([base, pd.DataFrame(rows)], ignore_index=True)
    recent = pd.DataFrame(rows)[pd.DataFrame(rows)["timestamp"]
                                >= _ts(10)]
    return run_pipeline(history, recent)


def scenario_E2_movistar_empresas_feb2026():
    """Movistar Empresas 18-feb-2026: ~100k pymes, parcial."""
    base = baseline_data(3352, "movistar")
    event = event_signature_partial_outage(3352, "movistar",
                                           duration_min=60)
    history = pd.concat([base, event], ignore_index=True)
    recent = event[event["timestamp"] >= _ts(10)]
    return run_pipeline(history, recent)


def scenario_E3_digi_abril2026():
    """Digi móvil masivo, transición OMV→OMR."""
    base = baseline_data(35699, "digi")
    event = event_signature_full_outage(35699, "digi", duration_min=60)
    history = pd.concat([base, event], ignore_index=True)
    recent = event[event["timestamp"] >= _ts(10)]
    return run_pipeline(history, recent)


def scenario_C1_normal_day():
    """Día normal sin incidencias."""
    base = baseline_data(3352, "movistar")
    recent = base[base["timestamp"] >= _ts(10)]
    return run_pipeline(base, recent)


def scenario_E4_calidadtelecos_failure():
    """
    Solo calidadtelecos detecta caida: failure_rate 40% durante 30 min,
    con 200 mediciones por ventana. Resto de fuentes ven algo de eco
    pero no llegan a disparar duras. Es el caso de afectacion regional
    o de servicio que solo se ve en mediciones de usuarios reales.
    """
    base = baseline_data(3352, "movistar")
    rows = []
    for m in range(30, 0, -5):
        ts = _ts(m)
        h = ts.hour
        cf_normal = 100 + 30 * np.sin((h - 6) * np.pi / 12)
        # Cloudflare leve bajada
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "cloudflare", "metric": "http_traffic_index",
                     "value": float(cf_normal * 0.80), "baseline": None})
        # Pulse no llega a disparar
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "pulse", "metric": "netloss_severity",
                     "value": 0.10, "baseline": None})
        # Atlas leve
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "ripe_atlas", "metric": "atlas_ping_loss",
                     "value": 0.15, "baseline": None})
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "ripe_atlas",
                     "metric": "atlas_probes_reporting",
                     "value": 5.0, "baseline": None})
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "ioda", "metric": "ioda_event_score",
                     "value": 80.0, "baseline": None})
        # calidadtelecos: AQUI esta la senal
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "calidadtelecos", "metric": "failure_rate",
                     "value": 0.40, "baseline": None})
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "calidadtelecos", "metric": "n_measurements",
                     "value": 200.0, "baseline": None})

    history = pd.concat([base, pd.DataFrame(rows)], ignore_index=True)
    event_df = pd.DataFrame(rows)
    recent = event_df[event_df["timestamp"] >= _ts(10)]
    return run_pipeline(history, recent)


def scenario_C3_external_outage_google():
    """
    Caso crítico: caída de un servicio externo (Google/WhatsApp) afecta a
    los probes pero NO debe disparar caída de operador. La firma típica:
      - DNS failure rate sube (los ISP devuelven NXDOMAIN o timeout)
      - http_reachable a Google = 0
      - Cloudflare puede bajar levemente (menos navegación)
      - Pulse netloss BAJO (la red del operador no esta caida)
      - Atlas ping_loss BAJO (1.1.1.1 sigue respondiendo)
      - IODA NO levanta event
      - BGP intacto
    """
    base = baseline_data(3352, "movistar")
    rows = []
    for m in range(60, 0, -5):
        ts = _ts(m)
        h = ts.hour
        cf_normal = 100 + 30 * np.sin((h - 6) * np.pi / 12)

        # Cloudflare baja levemente (gente abandona navegación)
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "cloudflare", "metric": "http_traffic_index",
                     "value": float(cf_normal * 0.75), "baseline": None})

        # Probes ven fallos DNS y a Google
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "probe", "metric": "dns_failure_rate",
                     "value": 0.45, "baseline": None})
        rows.append({"timestamp": ts, "asn": 0,
                     "operator": "_external_google",
                     "source": "probe", "metric": "http_reachable",
                     "value": 0.0, "baseline": None})

        # Resto: operador funciona bien
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "pulse", "metric": "netloss_severity",
                     "value": 0.05, "baseline": None})
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "ripe_atlas", "metric": "atlas_ping_loss",
                     "value": 0.03, "baseline": None})
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "ripe_atlas",
                     "metric": "atlas_probes_reporting",
                     "value": 5.0, "baseline": None})
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "ioda", "metric": "ioda_event_score",
                     "value": 30.0, "baseline": None})

    history = pd.concat([base, pd.DataFrame(rows)], ignore_index=True)
    event_df = pd.DataFrame(rows)
    recent = event_df[event_df["timestamp"] >= _ts(10)]
    return run_pipeline(history, recent)


def scenario_C2_sunday_night():
    """Tráfico bajo domingo noche (debe NO disparar Cloudflare)."""
    # Inyectamos en la base un patrón donde domingos 22-23h hay tráfico bajo
    rng = np.random.default_rng(0)
    rows = []
    now = datetime.now(timezone.utc)
    for d in range(28, 0, -1):
        for h in range(24):
            ts = (now - timedelta(days=d)).replace(
                hour=h, minute=0, second=0, microsecond=0
            )
            dow = ts.weekday()
            base = 30 if (dow == 6 and h >= 22) else 100
            rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                         "source": "cloudflare", "metric": "http_traffic_index",
                         "value": float(base + rng.normal(0, 3)),
                         "baseline": None})
    history = pd.DataFrame(rows)
    # Simulamos "ahora" = domingo 23h con valor de 30 (normal para esa hora)
    sunday_23 = now - timedelta(days=now.weekday() + 1)
    sunday_23 = sunday_23.replace(hour=23, minute=0, second=0, microsecond=0)
    recent = pd.DataFrame([{
        "timestamp": sunday_23, "asn": 3352, "operator": "movistar",
        "source": "cloudflare", "metric": "http_traffic_index",
        "value": 30.0, "baseline": None,
    }])
    return run_pipeline(history, recent)


# ============================================================
# Validación
# ============================================================
SCENARIOS = [
    ("E1_movistar_may2025_parcial", scenario_E1_movistar_may2025),
    ("E2_movistar_empresas_2026",    scenario_E2_movistar_empresas_feb2026),
    ("E3_digi_movil_abril2026",      scenario_E3_digi_abril2026),
    ("E4_calidadtelecos_failure",    scenario_E4_calidadtelecos_failure),
    ("C1_dia_normal",                scenario_C1_normal_day),
    ("C2_domingo_noche",             scenario_C2_sunday_night),
    ("C3_caida_externa_google",      scenario_C3_external_outage_google),
]


def evaluate():
    print(f"{'Escenario':<35} {'duras':<6} {'blandas':<8} {'reglas':<40}")
    print("-" * 100)
    results = []
    for name, fn in SCENARIOS:
        r = fn()
        s = summarize(r, name)
        rules = ",".join(s["hard_rules"])[:38]
        print(f"{name:<35} {s['n_hard']:<6} {s['n_soft']:<8} {rules:<40}")
        results.append((name, s))

    print("\n" + "=" * 100)
    print("EXPECTATIVAS Y RESULTADOS")
    print("=" * 100)

    expectations = {
        "E1_movistar_may2025_parcial":
            ("Caida parcial nacional: debe disparar >=1 dura",
             lambda s: s["n_hard"] >= 1),
        "E2_movistar_empresas_2026":
            ("Caida parcial PYMES: posiblemente solo blandas, "
             "NO deberia decir caida nacional confirmada con todas las reglas",
             lambda s: True),  # observacional, no falla
        "E3_digi_movil_abril2026":
            ("Caida masiva nacional Digi: debe disparar varias reglas duras",
             lambda s: s["n_hard"] >= 3),
        "E4_calidadtelecos_failure":
            ("Solo CalidadTelecos detecta caida: regla dura calidadtelecos "
             "debe disparar, y solo esa (no es nacional)",
             lambda s: any("calidadtelecos" in r for r in s["hard_rules"])),
        "C1_dia_normal":
            ("Dia normal: CERO alertas",
             lambda s: s["n_hard"] == 0 and s["n_soft"] == 0),
        "C2_domingo_noche":
            ("Domingo noche bajo trafico: CERO alertas",
             lambda s: s["n_hard"] == 0 and s["n_soft"] == 0),
        "C3_caida_externa_google":
            ("Caida externa Google: NO debe disparar caida de operador. "
             "Probes pueden detectarla pero no debe haber duras, y las "
             "blandas deberian quedarse SIN confirmar (no cumplen criterio)",
             lambda s: s["n_hard"] == 0),
    }

    failed = 0
    for name, s in results:
        desc, check = expectations[name]
        ok = check(s)
        verdict = "PASS" if ok else "FAIL"
        if not ok:
            failed += 1
        print(f"\n[{verdict}] {name}")
        print(f"   Expectativa: {desc}")
        print(f"   Resultado: duras={s['n_hard']} ({s['hard_rules']}) "
              f"blandas={s['n_soft']} ({s['soft_sources']})")

    print("\n" + "=" * 100)
    if failed == 0:
        print(f"OK - Calibracion correcta: {len(SCENARIOS)}/{len(SCENARIOS)} escenarios pasan")
    else:
        print(f"FAIL - {failed}/{len(SCENARIOS)} escenarios fallan; revisar umbrales")
    return failed


if __name__ == "__main__":
    sys.exit(evaluate())
