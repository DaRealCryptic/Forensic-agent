# modules/file_scanner.py
import os, re, json, time, sqlite3, hashlib, fnmatch
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed

# robust import so script/module both work
try:
    from modules.file_ml import score_file
except Exception:
    import sys
    sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
    from modules.file_ml import score_file

# optional deps
try:
    import yara  # type: ignore
    YARA_OK = True
except Exception:
    YARA_OK = False

try:
    import pefile  # type: ignore
    PE_OK = True
except Exception:
    PE_OK = False

try:
    from elftools.elf.elffile import ELFFile  # type: ignore
    ELF_OK = True
except Exception:
    ELF_OK = False

try:
    import ssdeep  # type: ignore
    SSDEEP_OK = True
except Exception:
    SSDEEP_OK = False

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CONFIG_FILE = os.path.join(ROOT_DIR, "config.json")
IOC_DB = os.path.join(ROOT_DIR, "datasets", "ioc.db")
LOG_FILE = os.path.join(ROOT_DIR, "logs", "file_scanner.jsonl")

# ------------- config -------------
def load_config():
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except FileNotFoundError:
        cfg = {}
    cfg.setdefault("file_scanner_verbose", False)
    cfg.setdefault("scan_locations", [os.path.expanduser("~")])
    cfg.setdefault("file_scanner_threads", 4)
    cfg.setdefault("file_scanner_follow_symlinks", False)
    cfg.setdefault("max_size_mb", 100)
    cfg.setdefault("scan_exclude_globs", [])
    # YARA
    cfg.setdefault("yara_enabled", False)
    cfg.setdefault("yara_rules_dir", "rules")
    cfg.setdefault("yara_max_size_mb", 8)
    # ML
    cfg.setdefault("file_ml_enabled", True)
    cfg.setdefault("file_ml_model", "models/file_lr.json")
    cfg.setdefault("file_ml_threshold", 0.72)
    # ssdeep
    cfg.setdefault("ssdeep_enabled", False)
    # IOC hash check uses ioc.db
    return cfg

CFG = load_config()
VERBOSE = bool(CFG.get("file_scanner_verbose", False))
MAX_SIZE = int(CFG.get("max_size_mb", 100)) * 1024 * 1024

# ------------- utils -------------
def now_iso():
    return datetime.now(timezone.utc).isoformat() + "Z"

def log_jsonl(obj):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")

def sha256_path(path):
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1<<20), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None

def read_head(path, n=4096):
    try:
        with open(path, "rb") as f:
            return f.read(n)
    except Exception:
        return b""

def is_excluded(path: str) -> bool:
    for g in CFG.get("scan_exclude_globs", []):
        if fnmatch.fnmatch(path, g):
            return True
    return False

def sniff_type(head: bytes) -> str:
    if head.startswith(b"MZ"): return "PE"
    if head.startswith(b"\x7fELF"): return "ELF"
    if head[:2] == b"#!": return "SCRIPT"
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"): return "ZIP"
    if head.startswith(b"\x1F\x8B"): return "GZIP"
    return "OTHER"

# ------------- IOC hash store -------------
def load_ioc_hashes():
    s = set()
    if not os.path.exists(IOC_DB):
        return s
    try:
        conn = sqlite3.connect(IOC_DB)
        cur = conn.cursor()
        for (h,) in cur.execute("SELECT hash FROM hashes"):
            if h: s.add(h.strip().lower())
    except Exception:
        pass
    finally:
        try: conn.close()
        except Exception: pass
    return s

IOC_HASHES = load_ioc_hashes()

# ------------- YARA -------------
def compile_yara_rules():
    if not YARA_OK or not bool(CFG.get("yara_enabled", False)):
        return None
    rules_dir = os.path.join(ROOT_DIR, CFG.get("yara_rules_dir", "rules"))
    if not os.path.isdir(rules_dir):
        return None
    rule_files = {}
    for root, _, files in os.walk(rules_dir):
        for f in files:
            if f.lower().endswith((".yar",".yara")):
                rule_files[os.path.join(root, f)] = os.path.join(root, f)
    if not rule_files:
        return None
    try:
        return yara.compile(filepaths=rule_files)
    except Exception:
        return None

YARA_RULES = compile_yara_rules()

def run_yara(path: str, size: int, max_mb: int) -> list:
    if not YARA_RULES:
        return []
    if size > max_mb * 1024 * 1024:
        return []
    try:
        matches = YARA_RULES.match(path, timeout=5)
        out=[]
        for m in matches:
            out.append({"rule": m.rule, "tags": list(m.tags), "meta": dict(m.meta or {})})
        return out
    except Exception:
        return []

# ------------- PE/ELF metadata -------------
def pe_metadata(path: str) -> dict|None:
    if not PE_OK:
        return None
    try:
        pe = pefile.PE(path, fast_load=True)
        meta = {}
        # imphash
        try:
            pe.parse_data_directories()
        except Exception:
            pass
        try:
            meta["imphash"] = pe.get_imphash()
        except Exception:
            meta["imphash"] = None
        # imports of network-ish apis
        net_syms = {"WinHttpOpen","WinHttpConnect","HttpOpenRequest","InternetOpenA","InternetOpenUrlA","URLDownloadToFileA",
                    "WSAStartup","send","recv","connect","bind"}
        seen = False
        try:
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for dll in pe.DIRECTORY_ENTRY_IMPORT:
                    for imp in dll.imports or []:
                        n = (imp.name or b"").decode(errors="ignore")
                        if n in net_syms:
                            seen = True; break
                    if seen: break
        except Exception:
            pass
        meta["net_imports"] = seen
        # sections high entropy
        high = 0
        try:
            for s in pe.sections or []:
                data = s.get_data()[:65536] if hasattr(s,"get_data") else b""
                if data:
                    ent = _entropy_bytes(data)
                    if ent >= 7.2:
                        high += 1
        except Exception:
            pass
        meta["high_entropy_sections"] = high
        # signing (very coarse): presence of security dir
        try:
            sd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
            meta["signed"] = bool(sd and sd.Size > 0)
        except Exception:
            meta["signed"] = False
        return meta
    except Exception:
        return None

def _entropy_bytes(bs: bytes) -> float:
    if not bs: return 0.0
    from collections import Counter
    c = Counter(bs)
    N = len(bs)
    import math
    return -sum((n/N) * math.log2(n/N) for n in c.values())

def elf_metadata(path: str) -> dict|None:
    if not ELF_OK:
        return None
    try:
        with open(path, "rb") as f:
            ef = ELFFile(f)
            out = {"is_dynamic": False, "packed_upx": False, "net_imports": False}
            try:
                out["is_dynamic"] = bool(ef.get_section_by_name(".dynsym"))
            except Exception:
                pass
            try:
                for sec_name in (".upx",".UPX"):
                    if ef.get_section_by_name(sec_name):
                        out["packed_upx"] = True
                        break
            except Exception:
                pass
            # crude net imports via strings in dynsym
            try:
                ds = ef.get_section_by_name(".dynsym")
                if ds:
                    names = set()
                    for sym in ds.iter_symbols():
                        names.add(sym.name)
                    for k in ("connect","send","recv","curl","http","socket","ssl"):
                        if any(k in n for n in names):
                            out["net_imports"] = True; break
            except Exception:
                pass
            return out
    except Exception:
        return None

# ------------- scan core -------------
def process_path(path: str):
    try:
        st = os.lstat(path)
        if not os.path.isfile(path) or is_excluded(path):
            return None
        size = st.st_size
        if size > MAX_SIZE:
            return None

        head = read_head(path, 4096)
        ftype = sniff_type(head)
        sha = sha256_path(path)

        yara_hits = run_yara(path, size, int(CFG.get("yara_max_size_mb", 8)))
        ioc_status = "OK/Unknown"
        if sha and sha.lower() in IOC_HASHES:
            ioc_status = "MALICIOUS (Hash)"

        pe_meta = pe_metadata(path) if ftype == "PE" else None
        elf_meta = elf_metadata(path) if ftype == "ELF" else None

        ml_block = None
        ml_status = None
        if bool(CFG.get("file_ml_enabled", True)):
            prob, label, feats, top = score_file(
                path, size, head, pe_meta, elf_meta,
                model_path=os.path.join(ROOT_DIR, CFG.get("file_ml_model","models/file_lr.json")),
                threshold=float(CFG.get("file_ml_threshold", 0.72))
            )
            ml_block = {"score": round(prob,4), "label": label, "threshold": float(CFG.get("file_ml_threshold", 0.72)), "top_contributors": top}
            ml_status = "LIKELY_MALICIOUS (ML)" if label.startswith("Likely") else "Benign (ML)"

        ssdeep_hash = None
        if bool(CFG.get("ssdeep_enabled", False)) and SSDEEP_OK:
            try:
                ssdeep_hash = ssdeep.hash_from_file(path)
            except Exception:
                ssdeep_hash = None

        status = ioc_status
        if status == "OK/Unknown":
            if yara_hits:
                status = "SUSPICIOUS (YARA)"
            if ml_status == "LIKELY_MALICIOUS (ML)":
                status = "LIKELY_MALICIOUS (ML)" if not yara_hits else "LIKELY_MALICIOUS (YARA+ML)"

        entry = {
            "timestamp": now_iso(),
            "file_path": path,
            "size_bytes": size,
            "permissions": f"{st.st_mode & 0o777:o}",
            "hash": sha,
            "type": ftype,
            "ioc_status": ioc_status,
            "yara_hits": yara_hits,
            "ml": ml_block,
            "ssdeep": ssdeep_hash,
            "pe_meta": pe_meta,
            "elf_meta": elf_meta,
            "status": status
        }

        if VERBOSE or status != "OK/Unknown":
            print(f"[FILE][{status}] {path}  size={size}  type={ftype}")
            if ml_block: print(f"  ML={ml_block['score']} ({ml_block['label']})  top={[t['feature'] for t in (ml_block['top_contributors'] or [])[:3]]}")
            if yara_hits: print(f"  YARA={len(yara_hits)} rules")

        log_jsonl(entry)
        return entry
    except Exception as e:
        log_jsonl({"timestamp": now_iso(), "event": "scan_error", "file_path": path, "error": str(e)})
        return None

def walk_paths():
    follow = bool(CFG.get("file_scanner_follow_symlinks", False))
    for base in CFG.get("scan_locations", []):
        base = os.path.abspath(os.path.expanduser(base))
        for root, dirs, files in os.walk(base, followlinks=follow):
            for name in files:
                yield os.path.join(root, name)

def main():
    print("[*] Starting File Scanner...")
    start = time.time()
    threads = max(1, int(CFG.get("file_scanner_threads", 4)))
    paths = list(walk_paths())
    count = 0
    if threads > 1:
        with ThreadPoolExecutor(max_workers=threads) as ex:
            futures = [ex.submit(process_path, p) for p in paths]
            for f in as_completed(futures):
                if f.result() is not None:
                    count += 1
    else:
        for p in paths:
            if process_path(p) is not None:
                count += 1
    dur = round(time.time() - start, 1)
    print(f"[*] File Scanner completed: {count} items scanned in {dur}s")

if __name__ == "__main__":
    main()
