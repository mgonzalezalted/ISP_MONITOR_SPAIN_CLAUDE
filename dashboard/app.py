"""
Dashboard Streamlit.
Lanzar con:  streamlit run dashboard/app.py
"""
import streamlit as st
import pandas as pd
import altair as alt
import sys
from pathlib import Path

# Permite importar desde la raíz
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from storage.db import (
    load_history, load_recent, load_alerts,
    load_incidents, load_open_incidents,
)
from detection.classification import (
    classify_and_explain, severity_emoji, TYPE_LABELS,
)
from config.isps import get_isp
from detection.zscore import (
    compute_baseline, detect_anomalies, cross_source_confirmation
)
from detection.meta_health import assess_source_health, overall_health
from config.settings import (
    BASELINE_WINDOW_DAYS, ZSCORE_THRESHOLD, MIN_SAMPLES, SPANISH_ASNS
)

st.set_page_config(page_title="ISP Monitor ES", layout="wide")
st.title("Monitor de operadores españoles")

# Cargar datos
history = load_history(days=BASELINE_WINDOW_DAYS)
recent = load_recent(minutes=60)

if history.empty:
    st.warning("No hay datos. Ejecuta `python run_cycle.py` primero.")
    st.stop()

# --- Sección Salud del Monitor ---
st.subheader("Salud del monitor")
src_health = assess_source_health(recent)
summary = overall_health(src_health)

verdict_color = {
    "HEALTHY": "🟢",
    "DEGRADED": "🟡",
    "UNRELIABLE": "🔴",
    "UNKNOWN": "⚪",
}.get(summary["verdict"], "⚪")
h1, h2, h3, h4 = st.columns(4)
h1.metric(f"{verdict_color} Estado", summary["verdict"])
h2.metric("Fuentes OK", summary["ok"])
h3.metric("Fuentes STALE", summary["stale"])
h4.metric("Fuentes DOWN", summary["down"])

with st.expander("Detalle por fuente"):
    st.dataframe(
        src_health[["source", "status", "age_minutes",
                    "n_observations", "max_age_minutes"]],
        use_container_width=True,
    )

if summary["verdict"] == "UNRELIABLE":
    st.error("⚠️ El monitor está en estado UNRELIABLE. "
             "Las alertas de este momento pueden no ser de confianza.")
elif summary["verdict"] == "DEGRADED":
    st.warning("Algunas fuentes están degradadas. Revisar el detalle.")

# --- Sección Incidentes (centro de decisiones) ---
st.subheader("Incidentes")
open_inc = load_open_incidents()
if open_inc.empty:
    st.success("✅ Sin incidentes abiertos.")
else:
    # Enriquecer cada incidente con clasificación
    enriched = []
    for _, inc_row in open_inc.iterrows():
        isp = get_isp(inc_row["operator"])
        cls = classify_and_explain(
            inc_row.to_dict(),
            market_share=isp.market_share if isp else 0.0,
            legal_name=isp.legal_name if isp else inc_row["operator"],
        )
        enriched.append({**inc_row.to_dict(), **cls})
    enriched_df = pd.DataFrame(enriched)

    # Métricas por severidad
    critical = enriched_df[enriched_df["severity"] == "critical"]
    relevant = enriched_df[enriched_df["severity"] == "relevant"]
    noise = enriched_df[enriched_df["severity"] == "noise"]
    i1, i2, i3, i4 = st.columns(4)
    i1.metric("🔴 Críticos", len(critical))
    i2.metric("🟡 Relevantes", len(relevant))
    i3.metric("⚪ Ruido", len(noise))
    i4.metric("Operadores", enriched_df["operator"].nunique())

    # Ordenar por severidad: críticos primero
    severity_order = {"critical": 0, "relevant": 1, "noise": 2}
    enriched_df["_order"] = enriched_df["severity"].map(severity_order)
    enriched_df = enriched_df.sort_values(["_order", "confidence"],
                                          ascending=[True, False])

    for _, inc in enriched_df.iterrows():
        duration = (pd.Timestamp.now(tz="UTC")
                    - pd.Timestamp(inc["updated_at"]).tz_convert("UTC")
                   ).total_seconds() / 60
        title = (
            f"{inc['severity_emoji']} {inc['id']} | "
            f"{inc['operator'].upper()} | {inc['type_label']} | "
            f"confianza {inc['confidence']}% | "
            f"última actualización hace {int(duration)} min"
        )
        with st.expander(title, expanded=(inc["severity"] == "critical")):
            # Explicación en lenguaje natural arriba
            st.info(inc["explanation"])

            c1, c2 = st.columns(2)
            with c1:
                st.write(f"**Estado**: {inc['state']}")
                st.write(f"**Severidad**: {inc['severity']}")
                st.write(f"**Tipo**: {inc['type_label']}")
                st.write(f"**Confianza**: {inc['confidence']}/100")
            with c2:
                st.write(f"**ASN**: AS{inc['asn']}")
                st.write(f"**Abierto**: {inc['opened_at']}")
                st.write(f"**Última señal**: {inc['updated_at']}")
                st.write(f"**Fuentes**: {inc['sources_confirming'] or '—'}")
                st.write(f"**Reglas**: {inc['rules_fired'] or '—'}")

            # Botón copiable para Teams/correo
            st.code(inc["explanation"], language=None)

            # Línea temporal: alertas del operador del incidente
            inc_alerts = load_alerts(days=2)
            if not inc_alerts.empty:
                op_alerts = inc_alerts[inc_alerts["operator"] == inc["operator"]]
                op_alerts = op_alerts[
                    op_alerts["timestamp"] >= pd.Timestamp(inc["opened_at"])
                                              .tz_convert("UTC")
                ]
                if not op_alerts.empty:
                    st.markdown("**Línea temporal de alertas**")
                    chart = (
                        alt.Chart(op_alerts.assign(count=1))
                        .mark_circle(size=120)
                        .encode(
                            x="timestamp:T",
                            y=alt.Y("severity:N", title="Severidad"),
                            color=alt.Color("severity:N",
                                scale=alt.Scale(
                                    domain=["CRITICAL", "WARNING"],
                                    range=["#d62728", "#ff7f0e"])),
                            tooltip=["timestamp", "severity", "sources",
                                     "rules"],
                        )
                        .properties(height=120)
                    )
                    st.altair_chart(chart, use_container_width=True)

# Detección
baseline = compute_baseline(history, BASELINE_WINDOW_DAYS)
anomalies = detect_anomalies(recent, baseline, ZSCORE_THRESHOLD, MIN_SAMPLES)
confirmed = cross_source_confirmation(anomalies, min_sources=2)

# KPIs
c1, c2, c3 = st.columns(3)
c1.metric("Observaciones últ. 60 min", len(recent))
c2.metric("Anomalías", len(anomalies))
c3.metric("Operadores con caída confirmada", len(confirmed))

# Tabla de anomalías
st.subheader("Anomalías recientes")
if not anomalies.empty:
    st.dataframe(
        anomalies[["timestamp", "operator", "source", "metric",
                   "value", "baseline", "z_score"]]
        .sort_values("z_score", key=abs, ascending=False),
        use_container_width=True,
    )
else:
    st.info("Sin anomalías en este momento.")

# Series temporales por operador
st.subheader("Series por operador y fuente")
operators = [op["label"] for op in SPANISH_ASNS]
op_sel = st.selectbox("Operador", operators)
sources = sorted(history["source"].unique())
src_sel = st.selectbox("Fuente", sources)

subset = history[
    (history["operator"] == op_sel) & (history["source"] == src_sel)
]
if not subset.empty:
    chart = (
        alt.Chart(subset)
        .mark_line()
        .encode(
            x="timestamp:T",
            y="value:Q",
            color="metric:N",
            tooltip=["timestamp", "metric", "value"],
        )
        .properties(height=350)
    )
    st.altair_chart(chart, use_container_width=True)
else:
    st.info("Sin datos para esa combinación.")

# --- Alertas históricas ---
st.subheader("Alertas históricas (últimos 7 días)")
alerts_df = load_alerts(days=7)
if alerts_df.empty:
    st.info("Sin alertas registradas.")
else:
    crit = alerts_df[alerts_df["severity"] == "CRITICAL"]
    warn = alerts_df[alerts_df["severity"] == "WARNING"]
    a1, a2, a3 = st.columns(3)
    a1.metric("Total", len(alerts_df))
    a2.metric("CRITICAL", len(crit))
    a3.metric("WARNING", len(warn))
    st.dataframe(
        alerts_df[["timestamp", "severity", "operator", "rules",
                   "sources", "monitor_ok", "details"]],
        use_container_width=True,
        hide_index=True,
    )
