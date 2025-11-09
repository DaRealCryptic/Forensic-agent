# modules/net_ml.py
import os, json, math, re

SUSP_TLDS = {"xyz","top","click","link","work","tk","ga","gq","ml","cf","ru","su","cn","icu","rest","cam","bar","mom","site","trade","pw"}
DYN_DNS_HINTS = {"duckdns","no-ip","dyndns","hopto","ddns","dynu","serve","sytes","zapto","gotdns","dlinkddns","myq-see"}
SUSP_KW = {"vpn","tor","exit","irc","miner","crypt","cnc","c2","bot","mal","skid"}

COMMON_PORTS = {80,443,53,123,25,110,143,993,995,587,22,21,8080,8443}
SUSP_PORTS   = {23,445,3389,6667,1337,25565,135,139,1900,4444,4443,1433,1521,3306,5432,5900,22}  # 22 can be noisy; leave weight modest

LOLBINS = {"powershell","wscript","cscript","mshta","rundll32","regsvr32","cmd.exe","cmd","python","curl","wget","pwsh"}

def _entropy(s: str) -> float:
    if not s: return 0.0
    from collections import Counter
    c = Counter(s)
    N = len(s)
    return -sum((n/N) * math.log2(n/N) for n in c.values())

def _digits_ratio(s: str) -> float:
    if not s: return 0.0
    digs = sum(ch.isdigit() for ch in s)
    return digs / max(1, len(s))

def feature_vector(r_ip: str | None, r_port: int | None, rdns: str | None,
                   proc_name: str | None, exe: str | None) -> dict:
    host = (rdns or "").lower().strip(".")
    name = (proc_name or "").lower()

    feats = {
        "bias": 1.0,
        "port_is_common": 1.0 if (r_port in COMMON_PORTS) else 0.0,
        "port_is_suspicious": 1.0 if (r_port in SUSP_PORTS) else 0.0,
        "rdns_present": 1.0 if bool(rdns) else 0.0,
        "rdns_susp_tld": 1.0 if (host.split(".")[-1] in SUSP_TLDS) else 0.0,
        "rdns_len": float(len(host)),
        "rdns_entropy": _entropy(host),
        "rdns_digits_ratio": _digits_ratio(host),
        "rdns_hyphens": float(host.count("-")),
        "rdns_dyn_dns": 1.0 if any(h in host for h in DYN_DNS_HINTS) else 0.0,
        "rdns_kw": 1.0 if any(k in host for k in SUSP_KW) else 0.0,
        "proc_lolbin": 1.0 if name in LOLBINS else 0.0,
        "exe_in_temp_or_downloads": 1.0 if (exe and ("/tmp/" in exe or "/Downloads/" in exe or "\\AppData\\Local\\Temp\\" in exe)) else 0.0,
        "missing_rdns": 1.0 if not host else 0.0
    }
    return feats

DEFAULT_WEIGHTS = {
    "bias": -1.0,
    "port_is_common": -0.4,
    "port_is_suspicious": 0.9,
    "rdns_present": -0.2,
    "rdns_susp_tld": 0.9,
    "rdns_len": 0.01,
    "rdns_entropy": 0.35,
    "rdns_digits_ratio": 0.8,
    "rdns_hyphens": 0.15,
    "rdns_dyn_dns": 0.9,
    "rdns_kw": 0.6,
    "proc_lolbin": 0.7,
    "exe_in_temp_or_downloads": 0.8,
    "missing_rdns": 0.3
}

def _load_weights(path: str | None) -> dict:
    if path and os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                w = json.load(f)
            if isinstance(w, dict) and "bias" in w:
                return w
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

def score_connection(r_ip: str | None, r_port: int | None, rdns: str | None,
                     proc_name: str | None, exe: str | None,
                     model_path: str | None = None, threshold: float = 0.65):
    feats = feature_vector(r_ip, r_port, rdns, proc_name, exe)
    weights = _load_weights(model_path)
    z = _dot(weights, feats)
    prob = _sigmoid(z)
    label = "Likely Suspicious Connection" if prob >= threshold else "Benign Connection"

    contribs = []
    for k, v in feats.items():
        w = float(weights.get(k, 0.0))
        contribs.append((k, w * float(v)))
    contribs.sort(key=lambda kv: kv[1], reverse=True)
    top = [{"feature": k, "contribution": round(val, 4)} for k, val in contribs[:6] if val > 0]

    return prob, label, feats, top
