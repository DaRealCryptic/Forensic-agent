# modules/url_ml.py
import os, json, math, re
from urllib.parse import urlparse, parse_qs

SHORTENERS = {
    "bit.ly","t.co","goo.gl","ow.ly","is.gd","tinyurl.com","cutt.ly","rebrand.ly",
    "buff.ly","lnkd.in","rb.gy","s.id"
}
SUSP_TLDS = {
    "xyz","top","click","link","work","tk","ga","gq","ml","cf","ru","su","cn","icu",
    "rest","cam","bar","mom","site","trade","pw"
}
SUSP_KW = {
    "login","signin","verify","update","reset","account","invoice","payment",
    "secure","confirm","unlock","suspend","appeal","ticket","helpdesk"
}

def _entropy(s: str) -> float:
    if not s: return 0.0
    from collections import Counter
    c = Counter(s)
    N = len(s)
    return -sum((n/N) * math.log2(n/N) for n in c.values())

def _is_ip_host(host: str) -> bool:
    if not host: return False
    h = host.strip("[]")
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", h):  # IPv4
        return True
    return ":" in h  # crude IPv6 test (good enough for features)

def _tld(host: str) -> str | None:
    if not host: return None
    parts = host.lower().strip(".").split(".")
    return parts[-1] if len(parts) >= 2 else None

def _has_at_in_netloc(netloc: str) -> bool:
    # userinfo trick: https://user:pass@host
    return "@" in netloc

def feature_vector(url: str) -> dict:
    try:
        u = urlparse(url)
    except Exception:
        u = None

    scheme = (u.scheme or "").lower() if u else ""
    netloc = (u.netloc or "").lower() if u else ""
    host = netloc.split("@")[-1] if "@" in netloc else netloc  # strip userinfo
    path = (u.path or "") if u else ""
    query = (u.query or "") if u else ""

    qdict = parse_qs(query, keep_blank_values=True)
    qkeys = list(qdict.keys())

    feats = {
        "bias": 1.0,
        "is_http": 1.0 if scheme == "http" else 0.0,                  # http (not https) is riskier
        "host_is_ip": 1.0 if _is_ip_host(host) else 0.0,              # raw IP host
        "tld_susp": 1.0 if (_tld(host) in SUSP_TLDS) else 0.0,        # suspicious TLD set
        "is_shortener": 1.0 if host in SHORTENERS else 0.0,           # known shortener
        "has_userinfo": 1.0 if _has_at_in_netloc(netloc) else 0.0,    # userinfo trick @
        "host_len": float(len(host)),
        "path_len": float(len(path)),
        "query_len": float(len(query)),
        "num_query_params": float(len(qkeys)),
        "path_entropy": _entropy(path),
        "query_entropy": _entropy(query),
        "susp_kw_path": 1.0 if any(k in path.lower() for k in SUSP_KW) else 0.0,
        "susp_kw_query": 1.0 if any(k in query.lower() for k in SUSP_KW) else 0.0,
        "has_hex_in_path": 1.0 if re.search(r"%[0-9a-fA-F]{2}", path) else 0.0,
        "many_digits_path": 1.0 if len(re.findall(r"\d", path)) >= 6 else 0.0,
    }
    return feats

# Default logistic weights (rough priors; override via JSON if needed)
DEFAULT_WEIGHTS = {
    "bias": -1.1,
    "is_http": 0.6,
    "host_is_ip": 1.1,
    "tld_susp": 1.0,
    "is_shortener": 0.9,
    "has_userinfo": 0.8,
    "host_len": 0.01,
    "path_len": 0.02,
    "query_len": 0.01,
    "num_query_params": 0.15,
    "path_entropy": 0.25,
    "query_entropy": 0.25,
    "susp_kw_path": 0.9,
    "susp_kw_query": 0.7,
    "has_hex_in_path": 0.3,
    "many_digits_path": 0.4
}

def _load_weights(path: str | None) -> dict:
    if path and os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                w = json.load(f)
            if isinstance(w, dict) and "bias" in w: return w
        except Exception:
            pass
    return DEFAULT_WEIGHTS

def _dot(w: dict, x: dict) -> float:
    keys = set(w) | set(x)
    return sum(float(w.get(k,0.0)) * float(x.get(k,0.0)) for k in keys)

def _sigmoid(z: float) -> float:
    if z >= 0:
        ez = math.exp(-z); return 1.0 / (1.0 + ez)
    ez = math.exp(z); return ez / (1.0 + ez)

def score_url(url: str, model_path: str | None = None, threshold: float = 0.70):
    feats = feature_vector(url)
    weights = _load_weights(model_path)
    z = _dot(weights, feats)
    prob = _sigmoid(z)
    label = "Likely Malicious URL" if prob >= threshold else "Benign URL"

    contribs = []
    for k, v in feats.items():
        w = float(weights.get(k, 0.0))
        contribs.append((k, w * float(v)))
    contribs.sort(key=lambda kv: kv[1], reverse=True)
    top = [{"feature": k, "contribution": round(val, 4)} for k, val in contribs[:6] if val > 0]

    return prob, label, feats, top
