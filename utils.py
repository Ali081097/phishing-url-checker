from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure", "account", "password",
    "bank", "payment", "confirm", "support", "helpdesk"
]

SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy"
}

def normalize_url(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        return ""
    # Eğer kullanıcı "example.com" girerse otomatik scheme ekleyelim
    if "://" not in raw:
        raw = "http://" + raw
    return raw

def extract_domain(url: str) -> str:
    try:
        parsed = urlparse(url)
        host = (parsed.netloc or "").lower()
        # "user:pass@host:port" gibi şeyleri temizle
        if "@" in host:
            host = host.split("@", 1)[1]
        # port varsa at
        if ":" in host:
            host = host.split(":", 1)[0]
        # www. temizle
        if host.startswith("www."):
            host = host[4:]
        return host
    except Exception:
        return ""

def looks_like_ip(domain: str) -> bool:
    # Basit IP kontrolü (IPv4)
    parts = domain.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not p.isdigit():
            return False
        n = int(p)
        if n < 0 or n > 255:
            return False
    return True