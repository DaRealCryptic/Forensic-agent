# modules/proc_ml.py
import os, json, math

# Heuristics: path rarity, LOLBins, cmdline length, net activity, privilege, entropy-ish signals
LOLBINS = {"powershell","wscript","cscript","mshta","rundll32","regsvr32","cmd","cmd.exe","python","pwsh","curl","wget","bash","sh"}
SUSP_DIR_HINTS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/home/", "\\AppData\\Local\\Temp\\", ":\\Users\\", ":\\Temp\\")

def _entropy_like(s: str) -> float:
    if not s: return 0.0
    from collections import Counter
    c = Counter(s)
    N = len(s)
    return -sum((n/N) * math.log2(n/N) for n in c.values())

def feature_vector(name: str|None, exe: str|None, cmdline: list[str]|None,
                   parent: str|None, cpu: float|None, mem: float|None,
                   is_root: bool, has_net: bool, open_ports: int,
                   cwd: str|None, age_sec: float|None) -> dict:
    nm = (name or "").lower()
    ex = (exe or "") or ""
    cl = " ".join(cmdline or [])
    feats = {
        "bias": 1.0,
        "is_lolbin": 1.0 if nm in LOLBINS else 0.0,
        "exec_in_user_tmp": 1.0 if any(h in ex for h in SUSP_DIR_HINTS) else 0.0,
        "cmd_len": float(len(cl)),
        "cmd_entropy": _entropy_like(cl[:256]),
        "has_net": 1.0 if has_net else 0.0,
        "open_ports": float(max(0, open_ports)),
        "is_root": 1.0 if is_root else 0.0,
        "cpu_pct": float(max(0.0, cpu or 0.0)),
        "mem_pct": float(max(0.0, mem or 0.0)),
        "parent_is_shell": 1.0 if (parent or "").lower() in {"bash","sh","zsh","cmd.exe","powershell","pwsh"} else 0.0,
        "age_short": 1.0 if (age_sec is not None and age_sec < 120) else 0.0,   # new processes are interesting
    }
    return feats

DEFAULT_WEIGHTS = {
    "bias": -1.2,
    "is_lolbin": 0.9,
    "exec_in_user_tmp": 1.1,
    "cmd_len": 0.01,
    "cmd_entropy": 0.25,
    "has_net": 0.5,
    "open_ports": 0.2,
    "is_root": 0.4,
    "cpu_pct": 0.03,
    "mem_pct": 0.02,
    "parent_is_shell": 0.6,
    "age_short": 0.3,
}

def _load_weights(path: str|None) -> dict:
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
        ez = math.exp(-z); return 1.0/(1.0+ez)
    ez = math.exp(z); return ez/(1.0+ez)

def score_process(name: str|None, exe: str|None, cmdline: list[str]|None,
                  parent: str|None, cpu: float|None, mem: float|None,
                  is_root: bool, has_net: bool, open_ports: int,
                  cwd: str|None, age_sec: float|None,
                  model_path: str|None=None, threshold: float=0.70):
    feats = feature_vector(name, exe, cmdline, parent, cpu, mem, is_root, has_net, open_ports, cwd, age_sec)
    w = _load_weights(model_path)
    z = _dot(w, feats)
    prob = _sigmoid(z)
    label = "Likely Suspicious Process" if prob >= threshold else "Benign Process"

    contribs = []
    for k, v in feats.items():
        contribs.append((k, float(w.get(k,0.0))*float(v)))
    contribs.sort(key=lambda kv: kv[1], reverse=True)
    top = [{"feature": k, "contribution": round(val,4)} for k, val in contribs[:6] if val > 0]

    return prob, label, feats, top
