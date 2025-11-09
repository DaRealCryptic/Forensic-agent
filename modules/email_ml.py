# modules/email_ml.py
import os, json, math, re
from statistics import mean
from email.utils import parseaddr
from urllib.parse import urlparse

# --------- utils
def tld_of(host: str) -> str | None:
    if not host: return None
    h = host.lower().strip(".")
    parts = h.split(".")
    return parts[-1] if len(parts) >= 2 else None

def is_ip_host(host: str) -> bool:
    if not host: return False
    h = host.strip("[]")
    # simple ipv4/ipv6 check
    ipv4 = re.match(r"^\d{1,3}(\.\d{1,3}){3}$", h)
    ipv6 = ":" in h
    return bool(ipv4 or ipv6)

def shannon_entropy(s: str) -> float:
    if not s: return 0.0
    from collections import Counter
    c = Counter(s)
    N = len(s)
    return -sum((n/N) * math.log2(n/N) for n in c.values())

def domain_of(url: str) -> str | None:
    try:
        return urlparse(url).netloc.lower()
    except Exception:
        return None

def has_non_ascii(s: str) -> bool:
    if not s: return False
    try:
        s.encode("ascii")
        return False
    except Exception:
        return True

# --------- feature engineering
SUSP_TLDS = {"xyz","top","click","link","work","tk","ga","gq","ml","cf","ru","su","cn","icu","rest","cam","bar","rest","mom","site","trade","pw"}
SHORTENERS = {"bit.ly","t.co","goo.gl","ow.ly","is.gd","tinyurl.com","cutt.ly","rebrand.ly","buff.ly","lnkd.in","rb.gy","s.id"}
FREE_PROVIDERS = {"gmail.com","yahoo.com","outlook.com","hotmail.com","live.com","aol.com","proton.me","protonmail.com","icloud.com","gmx.com","yandex.com","yandex.ru","mail.ru","zoho.com"}

def extract_from_domain(headers: dict) -> str | None:
    addr = parseaddr(headers.get("from") or "")[1]
    if not addr or "@" not in addr: return None
    return addr.split("@")[-1].lower()

def extract_reply_domain(headers: dict) -> str | None:
    addr = parseaddr(headers.get("reply_to") or "")[1]
    if not addr or "@" not in addr: return None
    return addr.split("@")[-1].lower()

def feature_vector(headers: dict, urls: list[str], body_text: str, attachments: list[dict]) -> dict:
    from_dom = extract_from_domain(headers) or ""
    reply_dom = extract_reply_domain(headers) or ""
    subj = (headers.get("subject") or "").lower()
    body = (body_text or "").lower()

    url_hosts = [domain_of(u) for u in urls]
    url_hosts = [h for h in url_hosts if h]
    uniq_hosts = list(dict.fromkeys(url_hosts))

    # counts / ratios
    num_urls = len(urls)
    num_domains = max(1, len(uniq_hosts))
    sus_tlds = [tld_of(h) for h in uniq_hosts]
    frac_susp_tld = (sum(1 for t in sus_tlds if t in SUSP_TLDS) / num_domains) if num_domains else 0.0
    has_ip_url = any(is_ip_host(h) for h in uniq_hosts)
    has_shortener = any(h in SHORTENERS for h in uniq_hosts)
    has_punycode = any("xn--" in h for h in uniq_hosts)
    has_nonascii_url = any(has_non_ascii(u) for u in urls)
    avg_dom_len = mean(len(h) for h in uniq_hosts) if uniq_hosts else 0.0
    avg_dom_entropy = mean(shannon_entropy(h) for h in uniq_hosts) if uniq_hosts else 0.0
    from_is_free = (from_dom in FREE_PROVIDERS) if from_dom else False
    reply_mismatch = (reply_dom and from_dom and reply_dom != from_dom)

    # URL vs From mismatch (fraction of URLs that don’t match the From domain)
    urls_to_from_mismatch = 0.0
    if from_dom and num_domains:
        urls_to_from_mismatch = sum(1 for h in uniq_hosts if h != from_dom and not h.endswith("." + from_dom)) / num_domains

    # keywords
    kw = ["urgent","verify","password","reset","update","account","invoice","payment","suspended","limited","action required","login","confirm"]
    subject_urgent = int(any(k in subj for k in kw))
    body_urgent = int(any(k in body for k in kw))

    # attachments
    num_at = len(attachments)
    risky_ext = {"exe","js","vbs","scr","com","bat","jar","ps1","cmd","cpl","iso","img","lnk"}
    macro_ext = {"docm","xlsm","pptm"}
    archive_ext = {"zip","rar","7z","tar","gz","bz2","xz","iso"}
    def ext_of(name):
        if not name: return ""
        name = name.lower()
        if "." in name: return name.rsplit(".",1)[-1]
        return ""

    has_exec_attach = any(ext_of(a.get("filename")) in risky_ext for a in attachments)
    has_macro_attach = any(ext_of(a.get("filename")) in macro_ext for a in attachments)
    has_archive_attach = any(ext_of(a.get("filename")) in archive_ext for a in attachments)

    feats = {
        "bias": 1.0,
        "num_urls": float(num_urls),
        "num_unique_domains": float(num_domains),
        "frac_susp_tld": float(frac_susp_tld),
        "has_ip_url": 1.0 if has_ip_url else 0.0,
        "has_shortener": 1.0 if has_shortener else 0.0,
        "has_punycode": 1.0 if has_punycode else 0.0,
        "has_nonascii_url": 1.0 if has_nonascii_url else 0.0,
        "avg_domain_length": float(avg_dom_len),
        "avg_domain_entropy": float(avg_dom_entropy),
        "from_free_provider": 1.0 if from_is_free else 0.0,
        "reply_to_mismatch": 1.0 if reply_mismatch else 0.0,
        "urls_to_from_mismatch": float(urls_to_from_mismatch),
        "subject_urgent": float(subject_urgent),
        "body_urgent": float(body_urgent),
        "num_attachments": float(num_at),
        "has_exec_attach": 1.0 if has_exec_attach else 0.0,
        "has_macro_attach": 1.0 if has_macro_attach else 0.0,
        "has_archive_attach": 1.0 if has_archive_attach else 0.0,
    }
    return feats

# --------- model weights (overrideable via JSON)
DEFAULT_WEIGHTS = {
    "bias": -1.20,
    "num_urls": 0.22,
    "num_unique_domains": 0.10,
    "frac_susp_tld": 1.30,
    "has_ip_url": 1.60,
    "has_shortener": 0.90,
    "has_punycode": 0.80,
    "has_nonascii_url": 0.60,
    "avg_domain_length": 0.02,
    "avg_domain_entropy": 0.35,
    "from_free_provider": 0.55,
    "reply_to_mismatch": 1.00,
    "urls_to_from_mismatch": 0.60,
    "subject_urgent": 0.70,
    "body_urgent": 0.45,
    "num_attachments": 0.20,
    "has_exec_attach": 2.10,
    "has_macro_attach": 1.20,
    "has_archive_attach": 0.30
}

def load_weights(model_path: str | None) -> dict:
    if model_path and os.path.exists(model_path):
        try:
            with open(model_path, "r", encoding="utf-8") as f:
                w = json.load(f)
            if isinstance(w, dict) and "bias" in w:
                return w
        except Exception:
            pass
    return DEFAULT_WEIGHTS

def dot(w: dict, x: dict) -> float:
    return sum(float(w.get(k,0.0)) * float(x.get(k,0.0)) for k in set(w) | set(x))

def sigmoid(z: float) -> float:
    # stable logistic
    if z >= 0:
        ez = math.exp(-z)
        return 1.0 / (1.0 + ez)
    else:
        ez = math.exp(z)
        return ez / (1.0 + ez)

def score_email(headers: dict, urls: list[str], body_text: str, attachments: list[dict], model_path: str | None = None, threshold: float = 0.65):
    feats = feature_vector(headers, urls, body_text, attachments)
    weights = load_weights(model_path)
    z = dot(weights, feats)
    prob = sigmoid(z)

    # contributions (positive only, top 6)
    contribs = []
    for k, v in feats.items():
        w = weights.get(k, 0.0)
        contribs.append((k, w * v))
    contribs.sort(key=lambda kv: kv[1], reverse=True)
    top = [ {"feature": k, "contribution": round(val, 4)} for k, val in contribs[:6] if val > 0 ]

    label = "Likely Phish" if prob >= threshold else "Benign"
    return prob, label, feats, top
