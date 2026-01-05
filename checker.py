from urllib.parse import urlparse
from utils import (
    normalize_url, extract_domain, looks_like_ip,
    SUSPICIOUS_KEYWORDS, SHORTENER_DOMAINS
)
def analyze_url(raw_url: str) -> dict:
    url = normalize_url(raw_url)
    if not url:
        return {"ok": False, "error": "Empty URL"}

    parsed = urlparse(url)
    domain = extract_domain(url)

    signals = []
    score = 0

    if parsed.scheme != "https":
        score += 15
        signals.append("Not using HTTPS")

    if domain and looks_like_ip(domain):
        score += 25
        signals.append("Domain is an IP address")

    if len(url) >= 80:
        score += 10
        signals.append("URL is unusually long")

    if domain and domain.count(".") >= 3:
        score += 10
        signals.append("Too many subdomains")

    lower = url.lower()
    hits = [k for k in SUSPICIOUS_KEYWORDS if k in lower]
    if hits:
        add = min(25, 5 * len(hits))
        score += add
        signals.append(f"Suspicious keywords found: {', '.join(hits[:6])}")

    if domain in SHORTENER_DOMAINS:
        score += 20
        signals.append("URL shortener domain")

    if "@" in url:
        score += 15
        signals.append("Contains '@' character")

    if "//" in parsed.path:
        score += 10
        signals.append("Contains double slashes in path")

    score = max(0, min(100, score))

    risk = "LOW"
    if score >= 60:
        risk = "HIGH"
    elif score >= 30:
        risk = "MEDIUM"

    return {
        "ok": True,
        "input": raw_url,
        "normalized": url,
        "domain": domain,
        "score": score,
        "risk": risk,
        "signals": signals
    }