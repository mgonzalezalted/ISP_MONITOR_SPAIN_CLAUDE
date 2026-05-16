#!/usr/bin/env python3
"""
Crea medidas periodicas RIPE Atlas para el monitor.
Ejecutar UNA VEZ por ASN. Las medidas resultantes corren 24/7
y son leidas por connectors/ripe_atlas.py en modo "scheduled".

Requiere RIPE_ATLAS_API_KEY (crear en https://atlas.ripe.net/keys
con permiso "Create a new user defined measurement").

Uso:
    export RIPE_ATLAS_API_KEY="..."
    python scripts/atlas_create_measurements.py --dry-run    # estima coste
    python scripts/atlas_create_measurements.py              # crea
    python scripts/atlas_create_measurements.py --asn 3352   # solo uno

Configuracion: 5 sondas por ASN, ping cada 240 s, DNS cada 600 s.
Coste estimado: ~13.000 creditos/dia por ASN, ~78.000/dia para 6
operadores. Con 1M creditos/mes de RIPE NCC member, queda holgado.
"""
import argparse
import json
import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import requests
from config.settings import SPANISH_ASNS

BASE = "https://atlas.ripe.net/api/v2"

PING_TARGET = "1.1.1.1"
DNS_TARGET  = "k.root-servers.net"
PROBES_PER_ASN = 5


def build_payload(asn: int, op_label: str, dry_run: bool) -> dict:
    return {
        "definitions": [
            {
                "type": "ping",
                "af": 4,
                "target": PING_TARGET,
                "description": f"CNMC monitor ping {op_label} AS{asn}",
                "interval": 240,
                "is_oneoff": False,
                "packets": 3,
            },
            {
                "type": "dns",
                "af": 4,
                "target": DNS_TARGET,
                "description": f"CNMC monitor DNS {op_label} AS{asn}",
                "query_class": "IN",
                "query_type": "A",
                "query_argument": "www.ripe.net",
                "interval": 600,
                "is_oneoff": False,
                "use_probe_resolver": True,
            },
        ],
        "probes": [{
            "type": "asn",
            "value": str(asn),
            "requested": PROBES_PER_ASN,
        }],
        "is_oneoff": False,
    }


def create(api_key: str, asn: int, op_label: str, dry_run: bool):
    payload = build_payload(asn, op_label, dry_run)
    if dry_run:
        print(f"[DRY-RUN] AS{asn} {op_label}: payload listo, no se envia")
        print(json.dumps(payload, indent=2))
        return None

    url = f"{BASE}/measurements/"
    headers = {
        "Authorization": f"Key {api_key}",
        "Content-Type": "application/json",
    }
    r = requests.post(url, headers=headers, data=json.dumps(payload), timeout=30)
    if r.status_code not in (200, 201):
        print(f"AS{asn} {op_label} ERROR: {r.status_code} {r.text}")
        return None
    data = r.json()
    ids = data.get("measurements", [])
    print(f"AS{asn} {op_label}: ping_msm_id={ids[0] if ids else '?'} "
          f"dns_msm_id={ids[1] if len(ids) > 1 else '?'}")
    return ids


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--asn", type=int)
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args()

    api_key = os.getenv("RIPE_ATLAS_API_KEY", "")
    if not args.dry_run and not api_key:
        print("ERROR: define RIPE_ATLAS_API_KEY")
        sys.exit(1)

    targets = SPANISH_ASNS if args.asn is None \
        else [op for op in SPANISH_ASNS if op["asn"] == args.asn]

    created = {}
    for op in targets:
        ids = create(api_key, op["asn"], op["label"], args.dry_run)
        if ids:
            created[op["asn"]] = {
                "ping_msm_id": ids[0] if len(ids) > 0 else None,
                "dns_msm_id":  ids[1] if len(ids) > 1 else None,
            }

    if created:
        print("\n# Pega esto en connectors/ripe_atlas.py reemplazando")
        print("# SCHEDULED_MEASUREMENTS:")
        print("SCHEDULED_MEASUREMENTS = {")
        for asn, ids in created.items():
            print(f"    {asn}: {ids!r},")
        print("}")


if __name__ == "__main__":
    main()
