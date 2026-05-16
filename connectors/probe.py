"""
Probes activos a endpoints públicos para detectar caídas parciales:
- Solo DNS (resolvers del ISP no responden, pero el BGP está OK)
- CG-NAT/saturación (paquetes salen pero los servicios externos fallan)
- Servicios concretos (Google, WhatsApp, banca)

Este es el flanco débil de Pulse/Cloudflare/RIPE y donde Downdetector
sí tiene ventaja. Con estos probes lo cubrimos.

Limitación: estos probes salen desde la máquina que ejecuta el cron,
no desde dentro de las redes de cada ISP. Idealmente se complementaría
con sondas RIPE Atlas anchored en cada ASN.
"""
import socket
import time
from datetime import datetime, timezone
import pandas as pd
import requests
from connectors.base import BaseConnector


# DNS resolvers públicos por operador (validar antes de producción)
ISP_RESOLVERS = {
    "movistar":  ["80.58.61.250", "80.58.61.254"],
    "orange":    ["62.36.225.150", "62.37.228.20"],
    "vodafone":  ["212.166.132.66", "212.73.32.67"],
    "masmovil":  ["217.76.128.4", "217.76.129.4"],
    "digi":      ["188.165.20.45"],
}

# Endpoints externos para probar conectividad de servicio
EXTERNAL_ENDPOINTS = [
    ("google",    "https://www.google.com/generate_204"),
    ("whatsapp",  "https://www.whatsapp.com/"),
    ("cloudflare","https://1.1.1.1/cdn-cgi/trace"),
]


class ProbeConnector(BaseConnector):
    source_name = "probe"
    timeout = 5

    def fetch(self) -> pd.DataFrame:
        rows = []
        ts = datetime.now(timezone.utc)

        # 1) DNS por operador
        for op in self.asns:
            label = op["label"]
            resolvers = ISP_RESOLVERS.get(label, [])
            if not resolvers:
                continue
            failures, latencies = 0, []
            for ip in resolvers:
                ok, ms = self._dns_check(ip, "www.cnmc.es")
                if not ok:
                    failures += 1
                else:
                    latencies.append(ms)

            rate = failures / len(resolvers) if resolvers else 0
            rows.append(self._make_row(
                asn=op["asn"], operator=label,
                metric="dns_failure_rate",
                value=float(rate), ts=ts,
            ))
            if latencies:
                rows.append(self._make_row(
                    asn=op["asn"], operator=label,
                    metric="dns_latency_ms",
                    value=float(sum(latencies) / len(latencies)), ts=ts,
                ))

        # 2) Conectividad a servicios externos (independiente de ISP)
        # Sirve como contexto: si fallan, probablemente el problema es
        # del servicio, no del operador.
        for name, url in EXTERNAL_ENDPOINTS:
            ok, ms = self._http_check(url)
            rows.append({
                "timestamp": ts,
                "asn": 0,
                "operator": f"_external_{name}",
                "source": self.source_name,
                "metric": "http_reachable",
                "value": 1.0 if ok else 0.0,
                "baseline": None,
            })

        return pd.DataFrame(rows) if rows else self._empty_df()

    @staticmethod
    def _dns_check(server_ip: str, hostname: str) -> tuple:
        """Resolver hostname usando el DNS server dado. Devuelve (ok, ms)."""
        try:
            import dns.resolver
        except ImportError:
            # Fallback ingenuo: solo comprueba TCP/53
            return ProbeConnector._tcp_check(server_ip, 53)

        try:
            resolver = dns.resolver.Resolver(configure=False)
            resolver.nameservers = [server_ip]
            resolver.timeout = 3
            resolver.lifetime = 3
            t0 = time.perf_counter()
            resolver.resolve(hostname, "A")
            ms = (time.perf_counter() - t0) * 1000
            return True, ms
        except Exception:
            return False, 0.0

    @staticmethod
    def _tcp_check(host: str, port: int) -> tuple:
        try:
            t0 = time.perf_counter()
            with socket.create_connection((host, port), timeout=3):
                ms = (time.perf_counter() - t0) * 1000
            return True, ms
        except Exception:
            return False, 0.0

    @staticmethod
    def _http_check(url: str) -> tuple:
        try:
            t0 = time.perf_counter()
            r = requests.get(url, timeout=5)
            ms = (time.perf_counter() - t0) * 1000
            return r.status_code < 500, ms
        except Exception:
            return False, 0.0
