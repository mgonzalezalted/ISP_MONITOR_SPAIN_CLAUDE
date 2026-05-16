"""
Conector Social Bluesky con filtros anti-ruido.

Sigue siendo señal blanda (NUNCA dispara sola), pero ahora produce
una métrica de mejor calidad:
  - Solo quejas con indicadores en español
  - Filtra cuentas/posts con patrones típicos de bot/spam
  - Cap a 15 menciones/h para que no escale linealmente con virales
"""
from datetime import datetime, timezone, timedelta
import re
import pandas as pd
from connectors.base import BaseConnector


KEYWORDS_PER_OPERATOR = {
    "movistar":  ["movistar caido", "movistar caído",
                  "sin cobertura movistar", "movistar no funciona"],
    "orange":    ["orange caido", "orange caído",
                  "sin cobertura orange"],
    "masmovil":  ["masmovil caido", "yoigo caido",
                  "masmovil no va"],
    "vodafone":  ["vodafone caido", "vodafone caído",
                  "sin cobertura vodafone"],
    "digi":      ["digi caido", "digi caído",
                  "sin cobertura digi"],
    "euskaltel": ["euskaltel caido", "euskaltel caído"],
}

# Patrones agresivos de spam/bot. Conservador a propósito:
# evita palabras frecuentes en quejas legítimas ("follow", "like", "rt")
# que la propuesta original incluía y producirían falsos negativos.
BOT_PATTERNS = re.compile(
    r"(\bairdrop\b|\bnft\b|\bcrypto\b|\bgiveaway\b|\bonlyfans\b"
    r"|\bporn\b|\bcasino\b|\bbet\b|\bclick aqui\b|\bclic aqui\b"
    r"|telegram\.me|t\.me/|whatsapp.{0,5}\+\d{6,}|wa\.me/)",
    re.IGNORECASE,
)

# Si NO aparece ningún indicador de queja en español, descartamos:
# evita falsos positivos en consultas que devuelven posts sobre el
# operador en otros contextos (ofertas, noticias, etc.).
SPANISH_INDICATORS = re.compile(
    r"\b(cae|cay[oó]|ca[íi]do|ca[íi]da|"
    r"no\s+va|no\s+funciona|sin\s+(?:se[ñn]al|cobertura|servicio|datos|internet)|"
    r"aver[íi]a|incidencia|corte|fallo|fallando|"
    r"se\s+(?:ha\s+)?ca[íi]do|est[áa]\s+ca[íi]do|desconect)\b",
    re.IGNORECASE,
)


class SocialConnector(BaseConnector):
    source_name = "social"
    BLUESKY_SEARCH = "https://public.api.bsky.app/xrpc/app.bsky.feed.searchPosts"

    def fetch(self) -> pd.DataFrame:
        rows = []
        since = datetime.now(timezone.utc) - timedelta(hours=1)
        ts = datetime.now(timezone.utc)

        for op in self.asns:
            label = op["label"]
            queries = KEYWORDS_PER_OPERATOR.get(label, [])
            valid_mentions = 0
            seen_authors = set()  # un autor solo cuenta una vez por ciclo

            for q in queries:
                data = self._get(
                    self.BLUESKY_SEARCH,
                    params={"q": q, "limit": 80, "lang": "es"},
                )
                posts = data.get("posts", [])

                for p in posts:
                    if not self._is_recent(p.get("indexedAt"), since):
                        continue
                    if self._is_likely_bot_or_noise(p):
                        continue
                    author_did = p.get("author", {}).get("did")
                    if author_did and author_did in seen_authors:
                        continue
                    if author_did:
                        seen_authors.add(author_did)
                    valid_mentions += 1

            # Cap a 15 para que un evento viral no rompa la escala.
            score = min(valid_mentions, 15)
            rows.append(self._make_row(
                asn=op["asn"], operator=label,
                metric="social_complaints_1h",
                value=float(score), ts=ts,
            ))

        return pd.DataFrame(rows) if rows else self._empty_df()

    @staticmethod
    def _is_recent(ts_str: str, since: datetime) -> bool:
        if not ts_str:
            return False
        try:
            t = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            return t >= since
        except Exception:
            return False

    @staticmethod
    def _is_likely_bot_or_noise(post: dict) -> bool:
        record = post.get("record") or {}
        author = post.get("author") or {}
        text = (record.get("text") or "")
        display = (author.get("displayName") or "")
        handle = (author.get("handle") or "")
        combined = f"{text} {display} {handle}".lower()

        if BOT_PATTERNS.search(combined):
            return True
        # Sin indicadores de queja en español -> no nos interesa
        if not SPANISH_INDICATORS.search(text):
            return True
        # Demasiado corto -> probablemente acrónimo o spam
        if len(text.strip()) < 15:
            return True
        # Más de 2 URLs es típico de cuentas de spam
        if text.lower().count("http") > 2:
            return True
        return False
