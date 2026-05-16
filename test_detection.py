"""
Smoke test de las reglas de detección con datos sintéticos.
Valida:
  - Pulse netloss dispara con 3 valores > 20%
  - BGP prefix drop dispara con caída >15%
  - Cloudflare seasonal dispara con caída >30% vs su (dow, hour)
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))

import numpy as np
import pandas as pd
from datetime import datetime, timezone, timedelta

from detection.pulse_rule import detect_pulse_netloss, detect_pulse_shutdown
from detection.bgp_rule import detect_bgp_prefix_drop
from detection.seasonal import compute_seasonal_baseline, detect_seasonal_anomalies

now = datetime.now(timezone.utc)


def test_pulse_netloss():
    rows = []
    # Orange: 3 ventanas seguidas con netloss alta
    for i in range(3):
        rows.append({
            "timestamp": now - timedelta(minutes=10*i),
            "asn": 12479, "operator": "orange", "source": "pulse",
            "metric": "netloss_severity", "value": 0.35, "baseline": None,
        })
    # Movistar: 3 ventanas pero por debajo del umbral
    for i in range(3):
        rows.append({
            "timestamp": now - timedelta(minutes=10*i),
            "asn": 3352, "operator": "movistar", "source": "pulse",
            "metric": "netloss_severity", "value": 0.10, "baseline": None,
        })
    df = pd.DataFrame(rows)
    result = detect_pulse_netloss(df)
    assert len(result) == 1, f"Esperado 1 alerta, recibido {len(result)}"
    assert result.iloc[0]["operator"] == "orange"
    print("OK pulse_netloss")


def test_bgp_prefix_drop():
    rows = []
    # Vodafone: 6h con 1000 prefijos, ahora 800 (caída 20%)
    for h in range(6*60, 15, -5):
        rows.append({
            "timestamp": now - timedelta(minutes=h),
            "asn": 6739, "operator": "vodafone", "source": "ripe",
            "metric": "announced_prefixes_count", "value": 1000.0, "baseline": None,
        })
    for h in range(15, 0, -1):
        rows.append({
            "timestamp": now - timedelta(minutes=h),
            "asn": 6739, "operator": "vodafone", "source": "ripe",
            "metric": "announced_prefixes_count", "value": 800.0, "baseline": None,
        })
    df = pd.DataFrame(rows)
    result = detect_bgp_prefix_drop(df)
    assert len(result) >= 1, f"Esperado >=1 alerta BGP, recibido {len(result)}"
    assert result.iloc[0]["operator"] == "vodafone"
    print("OK bgp_prefix_drop")


def test_seasonal_anomaly():
    rng = np.random.default_rng(42)
    rows = []
    # 28 días, una muestra por hora, con patrón horario
    for d in range(28, 0, -1):
        for h in range(24):
            ts = (now - timedelta(days=d)).replace(
                hour=h, minute=0, second=0, microsecond=0
            )
            base = 100 + 30 * np.sin((h - 6) * np.pi / 12)
            rows.append({
                "timestamp": ts, "asn": 3352, "operator": "movistar",
                "source": "cloudflare", "metric": "http_traffic_index",
                "value": float(base + rng.normal(0, 3)), "baseline": None,
            })
    history = pd.DataFrame(rows)

    # Trafico actual al 40% del valor esperado para esta hora
    current_h = now.hour
    expected = 100 + 30 * np.sin((current_h - 6) * np.pi / 12)
    current = pd.DataFrame([{
        "timestamp": now, "asn": 3352, "operator": "movistar",
        "source": "cloudflare", "metric": "http_traffic_index",
        "value": expected * 0.4, "baseline": None,
    }])

    baseline = compute_seasonal_baseline(history, window_days=28)
    result = detect_seasonal_anomalies(current, baseline)
    assert len(result) == 1, f"Esperado 1 anomalia seasonal, recibido {len(result)}"
    print("OK seasonal_anomaly")


def test_no_false_positive_sunday_night():
    """
    El test crítico que motivó el cambio: tráfico bajo domingo noche
    NO debe disparar si históricamente los domingos por la noche
    el tráfico es bajo.
    """
    rng = np.random.default_rng(0)
    rows = []
    for d in range(28, 0, -1):
        for h in range(24):
            ts = (now - timedelta(days=d)).replace(
                hour=h, minute=0, second=0, microsecond=0
            )
            dow = ts.weekday()
            # Domingos noche (dow=6, hora 22-23): siempre bajo
            if dow == 6 and h >= 22:
                base = 30
            else:
                base = 100
            rows.append({
                "timestamp": ts, "asn": 3352, "operator": "movistar",
                "source": "cloudflare", "metric": "http_traffic_index",
                "value": float(base + rng.normal(0, 3)), "baseline": None,
            })
    history = pd.DataFrame(rows)

    # Simular un domingo a las 23h con tráfico de 30 (normal para ese momento)
    sunday_23 = now - timedelta(days=now.weekday() + 1)  # último domingo
    sunday_23 = sunday_23.replace(hour=23, minute=0, second=0, microsecond=0)
    current = pd.DataFrame([{
        "timestamp": sunday_23, "asn": 3352, "operator": "movistar",
        "source": "cloudflare", "metric": "http_traffic_index",
        "value": 30.0, "baseline": None,
    }])
    baseline = compute_seasonal_baseline(history, window_days=28)
    result = detect_seasonal_anomalies(current, baseline)
    assert len(result) == 0, \
        f"FALSO POSITIVO domingo noche: {len(result)} alertas"
    print("OK no_false_positive_sunday_night")


def test_persistence_filters_isolated_spikes():
    """
    Una sola observación anómala NO debe disparar la alerta.
    Dos observaciones anómalas separadas 10+ min SÍ deben disparar.
    """
    from detection.persistence import require_persistence

    # Baseline: latencia DNS = 50ms ± 5ms
    baseline = pd.DataFrame([{
        "asn": 3352, "source": "probe", "metric": "dns_latency_ms",
        "mean": 50.0, "std": 5.0, "count": 200,
    }])

    # CASO 1: una observación aislada anómala (200ms)
    isolated = pd.DataFrame([{
        "timestamp": now, "asn": 3352, "operator": "movistar",
        "source": "probe", "metric": "dns_latency_ms",
        "value": 200.0, "baseline": 50.0, "z_score": 30.0,
    }])
    recent = pd.DataFrame([{
        "timestamp": now, "asn": 3352, "operator": "movistar",
        "source": "probe", "metric": "dns_latency_ms",
        "value": 200.0, "baseline": None,
    }])
    result = require_persistence(
        isolated, recent, baseline,
        z_threshold=2.5, min_duration_minutes=10, min_observations=2,
    )
    assert result.empty, f"Pico aislado NO deberia disparar, recibido {len(result)}"

    # CASO 2: tres observaciones anómalas en los últimos 15 min
    rows_anom = pd.DataFrame([
        {"asn": 3352, "operator": "movistar", "source": "probe",
         "metric": "dns_latency_ms", "value": 200.0, "baseline": None,
         "timestamp": now - timedelta(minutes=15)},
        {"asn": 3352, "operator": "movistar", "source": "probe",
         "metric": "dns_latency_ms", "value": 210.0, "baseline": None,
         "timestamp": now - timedelta(minutes=8)},
        {"asn": 3352, "operator": "movistar", "source": "probe",
         "metric": "dns_latency_ms", "value": 220.0, "baseline": None,
         "timestamp": now},
    ])
    sustained = pd.DataFrame([{
        "timestamp": now, "asn": 3352, "operator": "movistar",
        "source": "probe", "metric": "dns_latency_ms",
        "value": 220.0, "baseline": 50.0, "z_score": 34.0,
    }])
    result = require_persistence(
        sustained, rows_anom, baseline,
        z_threshold=2.5, min_duration_minutes=10, min_observations=2,
    )
    assert len(result) == 1, \
        f"Anomalia sostenida SI deberia disparar, recibido {len(result)}"
    print("OK persistence_filters_isolated_spikes")


def test_meta_health():
    """Comprueba que assess_source_health detecta fuentes mudas."""
    from detection.meta_health import assess_source_health, overall_health

    # Cloudflare OK (hace 5 min), pulse STALE (hace 70 min), bandaancha DOWN
    obs = pd.DataFrame([
        {"timestamp": now - timedelta(minutes=5), "source": "cloudflare",
         "asn": 3352, "operator": "movistar", "metric": "x",
         "value": 1.0, "baseline": None},
        {"timestamp": now - timedelta(minutes=70), "source": "pulse",
         "asn": 3352, "operator": "movistar", "metric": "x",
         "value": 1.0, "baseline": None},
    ])
    health = assess_source_health(obs)
    cf = health[health["source"] == "cloudflare"].iloc[0]
    pu = health[health["source"] == "pulse"].iloc[0]
    ba = health[health["source"] == "bandaancha"].iloc[0]
    assert cf["status"] == "OK", f"cloudflare deberia OK, got {cf['status']}"
    assert pu["status"] == "STALE", f"pulse deberia STALE, got {pu['status']}"
    assert ba["status"] == "DOWN", f"bandaancha deberia DOWN, got {ba['status']}"

    summary = overall_health(health)
    assert summary["verdict"] in ("DEGRADED", "UNRELIABLE")
    print("OK meta_health")


def test_calidadtelecos_failure_rule():
    """Tasa de fallo >= 30% en 2 ventanas consecutivas con suficientes
    mediciones debe disparar regla dura."""
    from detection.calidadtelecos_rule import detect_calidadtelecos_failure

    rows = []
    # 3 ventanas con failure_rate 35% y 200 mediciones cada una
    for i in range(3):
        ts = now - timedelta(minutes=5 * i)
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "calidadtelecos", "metric": "failure_rate",
                     "value": 0.35, "baseline": None})
        rows.append({"timestamp": ts, "asn": 3352, "operator": "movistar",
                     "source": "calidadtelecos", "metric": "n_measurements",
                     "value": 200.0, "baseline": None})
    # Otro operador con fallo alto pero pocas mediciones (debe ignorarse)
    for i in range(3):
        ts = now - timedelta(minutes=5 * i)
        rows.append({"timestamp": ts, "asn": 35699, "operator": "digi",
                     "source": "calidadtelecos", "metric": "failure_rate",
                     "value": 0.50, "baseline": None})
        rows.append({"timestamp": ts, "asn": 35699, "operator": "digi",
                     "source": "calidadtelecos", "metric": "n_measurements",
                     "value": 10.0, "baseline": None})

    df = pd.DataFrame(rows)
    result = detect_calidadtelecos_failure(df)
    assert len(result) == 1, f"Esperado 1 alerta, recibido {len(result)}"
    assert result.iloc[0]["operator"] == "movistar"
    print("OK calidadtelecos_failure_rule")


def test_incidents_basic_lifecycle():
    """Una alerta CRITICAL con 2 fuentes pesadas debe crear incidente
    abierto que pasa a confirmed por superar el umbral de confianza."""
    from detection.incidents import correlate, CONFIRMATION_SCORE

    new_alert = pd.DataFrame([{
        "timestamp": now, "severity": "CRITICAL",
        "operator": "movistar", "asn": 3352,
        "rules": "netloss>20% x3,atlas_loss>50% x2",
        "sources": "pulse,ripe_atlas",   # 30 + 25 = 55 puntos
        "monitor_ok": True,
        "details": "test",
    }])
    result = correlate(new_alert, pd.DataFrame())
    assert len(result["new"]) == 1, "Debe crearse 1 incidente"
    inc = result["new"][0]
    assert inc.confidence >= CONFIRMATION_SCORE, \
        f"Confianza {inc.confidence} debe alcanzar {CONFIRMATION_SCORE}"
    assert inc.state == "confirmed", f"Estado debe ser confirmed, es {inc.state}"
    assert inc.operator == "movistar"
    assert "pulse" in inc.sources_confirming
    assert "ripe_atlas" in inc.sources_confirming
    print("OK incidents_basic_lifecycle")


def test_incidents_correlation():
    """Dos alertas del mismo operador en ventana se acumulan al mismo INC."""
    from detection.incidents import correlate, Incident

    # Incidente abierto previo
    open_inc = pd.DataFrame([{
        "id": "INC-20260513-AAAAAA", "operator": "movistar", "asn": 3352,
        "opened_at": now - timedelta(minutes=10),
        "updated_at": now - timedelta(minutes=5),
        "closed_at": None, "state": "opened", "confidence": 30,
        "sources_confirming": "pulse", "rules_fired": "netloss>20% x3",
    }])
    new_alert = pd.DataFrame([{
        "timestamp": now, "severity": "CRITICAL",
        "operator": "movistar", "asn": 3352,
        "rules": "atlas_loss>50% x2",
        "sources": "ripe_atlas",
        "monitor_ok": True, "details": "test",
    }])
    result = correlate(new_alert, open_inc)
    assert len(result["new"]) == 0, "No debe crear incidente nuevo"
    assert len(result["updated"]) == 1, "Debe actualizar el existente"
    inc = result["updated"][0]
    assert inc.id == "INC-20260513-AAAAAA", "Debe ser el mismo ID"
    assert "ripe_atlas" in inc.sources_confirming
    assert inc.confidence == 55, f"30+25=55, recibido {inc.confidence}"
    print("OK incidents_correlation")


def test_incidents_resolution_by_gap():
    """Incidente sin alertas en >60 min debe cerrarse."""
    from detection.incidents import correlate

    old_inc = pd.DataFrame([{
        "id": "INC-20260513-OLD000", "operator": "movistar", "asn": 3352,
        "opened_at": now - timedelta(hours=3),
        "updated_at": now - timedelta(minutes=90),  # > 60 min
        "closed_at": None, "state": "confirmed", "confidence": 80,
        "sources_confirming": "pulse,ioda", "rules_fired": "x",
    }])
    result = correlate(pd.DataFrame(), old_inc)
    assert len(result["resolved_ids"]) == 1
    assert result["resolved_ids"][0] == "INC-20260513-OLD000"
    resolved_inc = next(i for i in result["updated"]
                        if i.id == "INC-20260513-OLD000")
    assert resolved_inc.state == "resolved"
    assert resolved_inc.closed_at is not None
    print("OK incidents_resolution_by_gap")


def test_isp_model():
    """El modelo ISP debe exponer datos consistentes."""
    from config.isps import SPANISH_ISPS, get_isp, get_isp_by_asn

    # Cobertura: todos los operadores principales
    labels = {i.label for i in SPANISH_ISPS}
    assert {"movistar", "orange", "vodafone", "masmovil", "digi"} <= labels

    # Lookup funcional
    movistar = get_isp("movistar")
    assert movistar.asn == 3352
    assert "fija" in movistar.segments
    assert "movil" in movistar.segments

    by_asn = get_isp_by_asn(35699)
    assert by_asn.label == "digi"

    # Market shares razonables (suman aprox 1.0)
    total = sum(i.market_share for i in SPANISH_ISPS)
    assert 0.9 <= total <= 1.0, f"market shares suman {total}"
    print("OK isp_model")


def test_classification_severity():
    """Confirmed en operador grande = critical; opened con baja confianza
    en pequeño = noise."""
    from detection.classification import classify_severity

    # Movistar (cuota 31%) confirmed -> critical
    assert classify_severity(80, 0.31, "confirmed") == "critical"
    # Euskaltel (cuota 1%) confirmed -> relevant (no critical)
    assert classify_severity(80, 0.01, "confirmed") == "relevant"
    # Movistar opened con poca confianza -> noise
    assert classify_severity(20, 0.31, "opened") == "noise"
    # Opened con confianza alta -> relevant
    assert classify_severity(75, 0.18, "opened") == "relevant"
    print("OK classification_severity")


def test_classification_type():
    """Inferencia de tipo según fuentes y reglas."""
    from detection.classification import classify_type

    # Caida total: red caida en varias fuentes
    assert classify_type(
        {"pulse", "ripe_atlas", "ioda"},
        {"netloss>20% x3", "atlas_loss>50% x2"}
    ) == "caida_total"

    # BGP: prefijos caen
    assert classify_type(
        {"ripe"},
        {"prefix_drop>15%"}
    ) == "problema_bgp"

    # DNS sin caida de red
    assert classify_type(
        {"probe"},
        {"dns_failure_rate_anomaly"}
    ) == "degradacion_dns"

    # Calidad CNMC sola
    assert classify_type(
        {"calidadtelecos"},
        {"calidadtelecos_failure>=30% x2"}
    ) == "degradacion_calidad"
    print("OK classification_type")


def test_classification_explanation():
    """El texto explicativo debe contener los elementos clave."""
    from detection.classification import classify_and_explain

    inc_row = {
        "operator": "movistar",
        "state": "confirmed",
        "confidence": 85,
        "sources_confirming": "pulse,ripe_atlas,ioda",
        "rules_fired": "netloss>20% x3,atlas_loss>50% x2,ioda_event_score>=200",
        "opened_at": now - timedelta(minutes=18),
        "updated_at": now,
        "closed_at": None,
    }
    result = classify_and_explain(
        inc_row, market_share=0.31, legal_name="Telefónica de España"
    )

    assert result["severity"] == "critical"
    assert result["type"] == "caida_total"
    text = result["explanation"]
    # El texto debe mencionar elementos clave
    assert "Telefónica de España" in text
    assert "movistar" in text
    assert "confirmado" in text
    assert "85%" in text
    assert "18 min" in text
    assert "Internet Society Pulse" in text
    assert "RIPE Atlas" in text
    print("OK classification_explanation")


if __name__ == "__main__":
    test_pulse_netloss()
    test_bgp_prefix_drop()
    test_seasonal_anomaly()
    test_no_false_positive_sunday_night()
    test_persistence_filters_isolated_spikes()
    test_meta_health()
    test_calidadtelecos_failure_rule()
    test_isp_model()
    test_incidents_basic_lifecycle()
    test_incidents_correlation()
    test_incidents_resolution_by_gap()
    test_classification_severity()
    test_classification_type()
    test_classification_explanation()
    print("\nTodos los tests OK")
