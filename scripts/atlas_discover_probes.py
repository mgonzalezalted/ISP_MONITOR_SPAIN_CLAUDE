#!/usr/bin/env python3
"""
Descubre probes RIPE Atlas activas en cada ASN español.
No requiere API key (la API de probes es publica).

Uso:
    python scripts/atlas_discover_probes.py
    python scripts/atlas_discover_probes.py --asn 3352
"""
import argparse
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import requests
from config.settings import SPANISH_ASNS

BASE = "https://atlas.ripe.net/api/v2"


def discover(asn: int) -> list:
    """Devuelve probes conectadas en el ASN dado."""
    url = f"{BASE}/probes/"
    params = {
        "asn_v4": asn,
        "status": 1,        # 1 = Connected
        "is_public": "true",
        "page_size": 200,
    }
    probes = []
    while url:
        r = requests.get(url, params=params if probes == [] else None, timeout=15)
        r.raise_for_status()
        data = r.json()
        probes.extend(data.get("results", []))
        url = data.get("next")
    return probes


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--asn", type=int, help="Solo este ASN")
    args = p.parse_args()

    targets = SPANISH_ASNS if args.asn is None \
        else [op for op in SPANISH_ASNS if op["asn"] == args.asn]

    print(f"{'Operador':<12} {'ASN':<8} {'Probes':<8} {'Anchors':<8} "
          f"{'IDs (primeros 10)'}")
    print("-" * 80)
    total = 0
    for op in targets:
        try:
            probes = discover(op["asn"])
        except Exception as e:
            print(f"{op['label']:<12} {op['asn']:<8} ERROR: {e}")
            continue
        anchors = [p for p in probes if p.get("is_anchor")]
        ids = [str(p["id"]) for p in probes[:10]]
        print(f"{op['label']:<12} {op['asn']:<8} {len(probes):<8} "
              f"{len(anchors):<8} {','.join(ids)}")
        total += len(probes)
    print(f"\nTotal de probes ES (operadores monitorizados): {total}")
    print("\nNota: ASNs sin probes -> no se pueden monitorizar via Atlas")
    print("      Considera patrocinar instalar probes en esos ASN o usar")
    print("      sondas de la red CNMC como alternativa.")


if __name__ == "__main__":
    main()
