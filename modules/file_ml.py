# modules/file_ml.py
import os, re, json, math, base64

SUSP_EXT = {".exe",".dll",".scr",".pif",".bat",".cmd",".vbs",".js",".jse",".ps1",".jar",".apk",".hta",".lnk",".chm",".iso",".img",".msi",".vbe",".wsf",".xlsm",".docm",".xlam",".xll"}
PATH_HINTS = ("/tmp/","/var/tmp/","/dev/shm/","/run/user/","/home/","\\AppData\\Local\\Temp\\",":\\Users\\",":\\Temp\\","/Downloads/","/download/")
SUSP_STR_KW = {"powershell","cmd.exe","wscript","cscript","mshta","rundll32","regsvr32","certutil","bitsadmin","curl","wget","python","pwsh",
               "VirtualAlloc","WriteProcessMemory","CreateRemoteThread","WinExec","URLDownloadToFile","socket","C2","discordapp","telegram","pastebin"}
B64_CHUNK = re.compile(r"(?:[A-Za-z0-9+/]{20,}={0,2})")
URL_RE = re.compile(r"(?i)\bhttps?://[^\s\"'<>)]+")

def _shannon_entropy(bs: bytes, max_bytes=1024*1024) -> float:
    if not bs: return 0.0
    data = bs[:max_bytes]
    from collections import Counter
    c = Counter(data)
    N = len(data)
    return -sum((n/N) * math.log2(n/N) for n in c.values())

def _safe_read(path: str, max_bytes: int = 1024*1024) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read(max_bytes)
    except Exception:
        return b""

def sniff_type(path: str, head: bytes) -> str:
    if head.startswith(b"MZ"): return "PE"
    if head.startswith(b"\x7fELF"): return "ELF"
    if head[:2] == b"#!": return "SCRIPT"
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"): return "ZIP"   # docx/jar/apk
    if head.startswith(b"\x1F\x8B"): return "GZIP"
    return "OTHER"

def strings_sample(bs: bytes, min_len=4, limit=2000):
    out = []
    cur = []
    for b in bs:
        if 32 <= b <= 126:
            cur.append(chr(b))
        else:
            if len(cur) >= min_len:
                out.append("".join(cur))
            cur = []
        if len(out) >= limit:
            break
    if len(cur) >= min_len:
        out.append("".join(cur))
    return out

def file_feature_vector(path: str, size: int, head: bytes, pe_meta: dict|None, elf_meta: dict|None) -> dict:
    lower = path.lower()
    ext = os.path.splitext(lower)[1]
    ftype = sniff_type(path, head)
    sample = head + _safe_read(path, 256*1024)  # head already included; add more up to ~257KB
    ent = _shannon_entropy(sample, max_bytes=len(sample))
    s = strings_sample(sample, limit=1200)
    text = " ".join(s[:400]).lower()

    feats = {
        "bias": 1.0,
        "size_mb": size / (1024.0*1024.0),
        "entropy": ent,
        "is_pe": 1.0 if ftype == "PE" else 0.0,
        "is_elf": 1.0 if ftype == "ELF" else 0.0,
        "is_script": 1.0 if ftype == "SCRIPT" else 0.0,
        "susp_ext": 1.0 if ext in SUSP_EXT else 0.0,
        "path_hint": 1.0 if any(h in lower for h in PATH_HINTS) else 0.0,
        "url_count": float(len(URL_RE.findall(text))),
        "b64_chunks": float(len(B64_CHUNK.findall(text))),
        "susp_kw": 1.0 if any(k in text for k in SUSP_STR_KW) else 0.0,
    }

    # PE-specific boosts (if provided)
    if pe_meta:
        feats.update({
            "pe_unsigned": 1.0 if not pe_meta.get("signed") else 0.0,
            "pe_high_entropy_secs": float(pe_meta.get("high_entropy_sections", 0)),
            "pe_has_net_imports": 1.0 if pe_meta.get("net_imports") else 0.0,
            "pe_imphash_present": 1.0 if bool(pe_meta.get("imphash")) else 0.0,
        })
    else:
        feats.update({"pe_unsigned":0.0,"pe_high_entropy_secs":0.0,"pe_has_net_imports":0.0,"pe_imphash_present":0.0})

    # ELF-specific boosts
    if elf_meta:
        feats.update({
            "elf_upx": 1.0 if elf_meta.get("packed_upx") else 0.0,
            "elf_has_net_imports": 1.0 if elf_meta.get("net_imports") else 0.0,
            "elf_dyn": 1.0 if elf_meta.get("is_dynamic") else 0.0,
        })
    else:
        feats.update({"elf_upx":0.0,"elf_has_net_imports":0.0,"elf_dyn":0.0})

    return feats

DEFAULT_WEIGHTS = {
    "bias": -1.2,
    "size_mb": 0.02,
    "entropy": 0.35,
    "is_pe": 0.2,
    "is_elf": 0.05,
    "is_script": 0.15,
    "susp_ext": 0.8,
    "path_hint": 0.7,
    "url_count": 0.12,
    "b64_chunks": 0.25,
    "susp_kw": 0.6,
    "pe_unsigned": 0.4,
    "pe_high_entropy_secs": 0.25,
    "pe_has_net_imports": 0.35,
    "pe_imphash_present": 0.05,
    "elf_upx": 0.5,
    "elf_has_net_imports": 0.35,
    "elf_dyn": 0.1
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
    return sum(float(w.get(k,0.0))*float(x.get(k,0.0)) for k in keys)

def _sigmoid(z: float) -> float:
    if z >= 0:
        ez = math.exp(-z); return 1.0/(1.0+ez)
    ez = math.exp(z); return ez/(1.0+ez)

def score_file(path: str, size: int, head: bytes, pe_meta: dict|None, elf_meta: dict|None,
               model_path: str|None=None, threshold: float=0.72):
    feats = file_feature_vector(path, size, head, pe_meta, elf_meta)
    w = _load_weights(model_path)
    z = _dot(w, feats)
    prob = _sigmoid(z)
    label = "Likely Malicious File" if prob >= threshold else "Benign File"

    # Top contributors (positive only)
    contribs = []
    for k, v in feats.items():
        contribs.append((k, float(w.get(k,0.0))*float(v)))
    contribs.sort(key=lambda kv: kv[1], reverse=True)
    top = [{"feature": k, "contribution": round(val, 4)} for k, val in contribs[:8] if val > 0]

    return prob, label, feats, top
