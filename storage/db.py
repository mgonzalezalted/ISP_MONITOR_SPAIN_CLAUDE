"""
Persistencia con DuckDB (encaja con tu stack actual).
Una sola tabla 'observations' siguiendo COMMON_SCHEMA.
"""
import duckdb
import pandas as pd
from pathlib import Path
from config.settings import DATA_DIR

DB_PATH = DATA_DIR / "monitor.duckdb"


def get_conn():
    conn = duckdb.connect(str(DB_PATH))
    conn.execute("""
        CREATE TABLE IF NOT EXISTS observations (
            timestamp TIMESTAMP,
            asn       INTEGER,
            operator  VARCHAR,
            source    VARCHAR,
            metric    VARCHAR,
            value     DOUBLE,
            baseline  DOUBLE
        );
        CREATE INDEX IF NOT EXISTS idx_obs_ts
            ON observations(timestamp, asn, source, metric);

        CREATE TABLE IF NOT EXISTS alerts (
            timestamp    TIMESTAMP,
            severity     VARCHAR,   -- CRITICAL | WARNING
            operator     VARCHAR,
            asn          INTEGER,
            rules        VARCHAR,   -- regla(s) que dispararon, CSV
            sources      VARCHAR,   -- fuentes implicadas, CSV
            monitor_ok   BOOLEAN,   -- si el monitor estaba saludable
            details      VARCHAR
        );
        CREATE INDEX IF NOT EXISTS idx_alerts_ts
            ON alerts(timestamp, operator, severity);

        CREATE TABLE IF NOT EXISTS incidents (
            id                  VARCHAR PRIMARY KEY,
            operator            VARCHAR,
            asn                 INTEGER,
            opened_at           TIMESTAMP,
            updated_at          TIMESTAMP,
            closed_at           TIMESTAMP,
            state               VARCHAR,    -- opened | confirmed | resolved
            confidence          INTEGER,    -- 0..100
            sources_confirming  VARCHAR,    -- CSV
            rules_fired         VARCHAR     -- CSV
        );
        CREATE INDEX IF NOT EXISTS idx_incidents_state
            ON incidents(state, operator);
    """)
    return conn


def append_observations(df: pd.DataFrame) -> int:
    if df is None or df.empty:
        return 0
    conn = get_conn()
    conn.register("df_tmp", df)
    conn.execute("INSERT INTO observations SELECT * FROM df_tmp")
    conn.unregister("df_tmp")
    n = len(df)
    conn.close()
    return n


def load_history(days: int = 30) -> pd.DataFrame:
    conn = get_conn()
    df = conn.execute(f"""
        SELECT *
        FROM observations
        WHERE timestamp >= NOW() - INTERVAL {days} DAY
    """).fetchdf()
    conn.close()
    return df


def load_recent(minutes: int = 30) -> pd.DataFrame:
    conn = get_conn()
    df = conn.execute(f"""
        SELECT *
        FROM observations
        WHERE timestamp >= NOW() - INTERVAL {minutes} MINUTE
    """).fetchdf()
    conn.close()
    return df


def append_alerts(alerts_df: pd.DataFrame) -> int:
    """Persiste alertas para auditoría. Cada fila debe tener:
       timestamp, severity, operator, asn, rules, sources, monitor_ok, details
    """
    if alerts_df is None or alerts_df.empty:
        return 0
    conn = get_conn()
    conn.register("df_tmp", alerts_df)
    conn.execute("INSERT INTO alerts SELECT * FROM df_tmp")
    conn.unregister("df_tmp")
    n = len(alerts_df)
    conn.close()
    return n


def load_alerts(days: int = 7) -> pd.DataFrame:
    conn = get_conn()
    df = conn.execute(f"""
        SELECT *
        FROM alerts
        WHERE timestamp >= NOW() - INTERVAL {days} DAY
        ORDER BY timestamp DESC
    """).fetchdf()
    conn.close()
    return df


def load_open_incidents() -> pd.DataFrame:
    conn = get_conn()
    df = conn.execute("""
        SELECT *
        FROM incidents
        WHERE state IN ('opened', 'confirmed')
        ORDER BY opened_at DESC
    """).fetchdf()
    conn.close()
    return df


def upsert_incidents(incidents: list) -> int:
    """Inserta o actualiza incidentes (lista de objetos Incident)."""
    if not incidents:
        return 0
    conn = get_conn()
    for inc in incidents:
        row = inc.to_row()
        # DELETE + INSERT como upsert simple
        conn.execute("DELETE FROM incidents WHERE id = ?", [row["id"]])
        conn.execute("""
            INSERT INTO incidents
            (id, operator, asn, opened_at, updated_at, closed_at,
             state, confidence, sources_confirming, rules_fired)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, [
            row["id"], row["operator"], row["asn"],
            row["opened_at"], row["updated_at"], row["closed_at"],
            row["state"], row["confidence"],
            row["sources_confirming"], row["rules_fired"],
        ])
    conn.close()
    return len(incidents)


def load_incidents(days: int = 7) -> pd.DataFrame:
    conn = get_conn()
    df = conn.execute(f"""
        SELECT *
        FROM incidents
        WHERE opened_at >= NOW() - INTERVAL {days} DAY
        ORDER BY opened_at DESC
    """).fetchdf()
    conn.close()
    return df
