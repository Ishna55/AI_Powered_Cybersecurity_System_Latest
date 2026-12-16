"""ML-assisted URL risk analysis. Does not visit URLs or query live reputation feeds."""
from pathlib import Path
from urllib.parse import urlparse, urlsplit, urlunsplit
import ipaddress, re, math, joblib
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
MODEL_PATH = ROOT / "models" / "url_model.joblib"
FEATURE_NAMES = ["url_length", "host_length", "path_length", "query_length", "dot_count", "hyphen_count", "digit_count", "at_count", "https", "is_ip", "shortener", "subdomain_count", "suspicious_term_count", "encoded_count", "has_port", "has_fragment", "double_slash_path", "punycode", "host_entropy", "https_token_in_host"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "ow.ly"}
WORDS = {"login", "verify", "secure", "account", "update", "confirm", "wallet", "bank", "gift", "prize", "free", "urgent", "password", "signin", "support", "payment", "unlock", "kyc", "bonus"}

def normalize_http_url(value):
    if not isinstance(value, str):
        raise ValueError("Provide the URL as a string.")
    raw = value.strip()
    if not raw or len(raw) > 2048:
        raise ValueError("URLs must contain between 1 and 2048 characters.")
    if any(ord(char) < 33 or ord(char) == 127 for char in raw) or "\\" in raw:
        raise ValueError("URLs cannot contain whitespace, control characters, or backslashes.")
    if re.search(r"%(?![0-9a-fA-F]{2})", raw):
        raise ValueError("The URL contains an invalid percent escape.")

    candidate = raw if "://" in raw else "https://" + raw
    try:
        parsed = urlsplit(candidate)
        scheme = parsed.scheme.lower()
        host = parsed.hostname
        port = parsed.port
    except ValueError as error:
        raise ValueError("The URL authority or port is malformed.") from error

    if scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Only HTTP and HTTPS URLs with a host are supported.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URLs containing embedded credentials are not accepted.")
    if parsed.netloc.endswith(":"):
        raise ValueError("The URL port is malformed.")
    if not host:
        raise ValueError("The URL must contain a host.")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("The URL port must be between 1 and 65535.")

    try:
        host = str(ipaddress.ip_address(host))
        is_ipv6 = ":" in host
    except ValueError:
        try:
            host = host.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as error:
            raise ValueError("The URL host is not a valid internationalized domain.") from error
        labels = host.split(".")
        if (len(host) > 253 or len(labels) < 2 or
                any(not label or len(label) > 63 or
                    re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) is None
                    for label in labels)):
            raise ValueError("The URL host is not a valid domain name or IP address.")
        is_ipv6 = False

    authority_host = f"[{host}]" if is_ipv6 else host
    if port is not None and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        authority_host = f"{authority_host}:{port}"
    normalized = urlunsplit((
        scheme,
        authority_host,
        parsed.path or "/",
        parsed.query,
        parsed.fragment,
    ))
    if len(normalized) > 2048:
        raise ValueError("The normalized URL must not exceed 2048 characters.")
    return normalized, host

def safe_url_preview(value):
    normalized, _ = normalize_http_url(value)
    parsed = urlsplit(normalized)
    return f"{parsed.scheme}://{parsed.netloc}/[path and query redacted]"

def _parse(value):
    raw = str(value).strip()
    candidate = raw if "://" in raw else "http://" + raw
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower().strip(".")
    if not host or "." not in host:
        raise ValueError("URL does not contain a recognizable host name.")
    return raw, parsed, host

def extract_url_features(value):
    raw, parsed, host = _parse(value)
    try:
        ipaddress.ip_address(host); is_ip = 1
    except ValueError:
        is_ip = 0
    terms = sum(1 for word in WORDS if word in (host + parsed.path.lower()))
    counts = {}
    for ch in host: counts[ch] = counts.get(ch, 0) + 1
    entropy = -sum((n/len(host))*math.log2(n/len(host)) for n in counts.values()) if host else 0
    path = parsed.path or ""
    try: port = parsed.port
    except ValueError: port = None
    features = [len(raw), len(host), len(path), len(parsed.query), raw.count("."), host.count("-"), sum(c.isdigit() for c in raw), raw.count("@"), int(parsed.scheme.lower()=="https"), is_ip, int(host in SHORTENERS), max(0, host.count(".")), terms, len(re.findall(r"%[0-9a-fA-F]{2}", raw)), int(port is not None), int(bool(parsed.fragment)), int("//" in path), int("xn--" in host), entropy, int("https" in host)]
    return dict(zip(FEATURE_NAMES, features)), host

class URLDetector:
    def __init__(self, model_path=MODEL_PATH):
        self.path = Path(model_path); self.model = None; self.metadata = {}
        if self.path.exists():
            try:
                bundle = joblib.load(self.path); self.model = bundle["model"]; self.metadata = bundle.get("metadata", {})
            except Exception: self.model = None
    @property
    def is_trained(self): return self.model is not None
    def analyze(self, value):
        try: features, host = extract_url_features(value)
        except Exception:
            return {"type":"url", "risk_score":80, "risk_level":"High", "classification":"Invalid or unusual URL format", "reasons":["The URL could not be parsed as a normal domain address."], "model_status":"not_scored", "disclaimer":"Format validation only; no website was visited."}
        if self.model is None:
            return {"type":"url", "risk_score":0, "risk_level":"Unknown", "classification":"URL model unavailable", "domain":host, "reasons":["Train the URL model by running python train.py."], "model_status":"unavailable"}
        x = np.array([[features[k] for k in FEATURE_NAMES]], dtype=float)
        probability = float(self.model.predict_proba(x)[0][1])
        label = int(self.model.predict(x)[0])
        # Scores are model outputs for structural similarity, not a probability of compromise.
        score = round(probability * 100)
        level = "High" if score >= 70 else "Medium" if score >= 40 else "Low"
        reasons=[]
        if features["https"] == 0: reasons.append("The URL does not use HTTPS.")
        if features["is_ip"]: reasons.append("The URL uses an IP address instead of a domain name.")
        if features["shortener"]: reasons.append("The domain is a URL shortener, so the final destination is obscured.")
        if features["at_count"]: reasons.append("The URL contains '@', which can obscure the destination.")
        if features["subdomain_count"] >= 3: reasons.append("The host contains several subdomain levels.")
        if features["suspicious_term_count"]: reasons.append("The host or path contains terms commonly seen in deceptive links.")
        if features["punycode"]: reasons.append("The domain uses punycode encoding; inspect for look-alike characters.")
        if not reasons: reasons.append("No obvious structural indicators were found; this does not establish safety.")
        reasons.insert(0, "URL machine-learning model classified this as " + ("phishing-like." if label else "less similar to the phishing-like training examples."))
        return {"type":"url", "risk_score":score, "risk_level":level, "classification":"Phishing-like URL pattern" if label else "No strong phishing-like pattern detected", "domain":host, "model_score":round(probability*100,2), "model_version":self.metadata.get("model_version","unknown"), "features":features, "reasons":reasons, "disclaimer":"Prototype structural classifier trained on synthetic examples. It does not visit the URL or check live threat intelligence. Low risk does not mean safe."}

_default = URLDetector()
def analyze_url(value): return _default.analyze(value)
