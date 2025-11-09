# modules/fs_watcher.py
import os, time, json, hashlib, fnmatch
from datetime import datetime, timezone

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CONFIG_FILE = os.path.join(ROOT_DIR, "config.json")
LOG_FILE = os.path.join(ROOT_DIR, "logs", "file_watcher.jsonl")

try:
    from watchdog.observers import Observer  # type: ignore
    from watchdog.events import FileSystemEventHandler  # type: ignore
    WD_OK = True
except Exception:
    WD_OK = False

def now_iso():
    return datetime.now(timezone.utc).isoformat() + "Z"

def load_cfg():
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except FileNotFoundError:
        cfg = {}
    cfg.setdefault("log_dir", "logs")
    cfg.setdefault("scan_locations", [os.path.expanduser("~"), "/tmp"])
    cfg.setdefault("fs_watcher_hash_max_mb", 8)
    cfg.setdefault("fs_watcher_verbose", False)
    cfg.setdefault("file_scanner_follow_symlinks", False)
    cfg.setdefault("scan_exclude_globs", [])
    return cfg

CFG = load_cfg()
VERBOSE = bool(CFG.get("fs_watcher_verbose", False))
HASH_MAX = int(CFG.get("fs_watcher_hash_max_mb", 8)) * 1024 * 1024

def log_jsonl(obj):
    path = LOG_FILE
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")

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

def sha256_path(path: str) -> str|None:
    try:
        st = os.stat(path)
        if not os.path.isfile(path) or st.st_size > HASH_MAX:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1<<20), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None

def evt_payload(event: str, src: str, dst: str|None=None):
    try:
        st = os.lstat(src)
        size = st.st_size
        perms = f"{st.st_mode & 0o777:o}"
        head = b""
        if os.path.isfile(src):
            try:
                with open(src, "rb") as f:
                    head = f.read(4096)
            except Exception:
                pass
        ftype = sniff_type(head) if head else None
        h = sha256_path(src) if event in ("created","modified","moved") and os.path.isfile(src) else None
    except FileNotFoundError:
        size = None; perms = None; ftype = None; h = None

    return {
        "timestamp": now_iso(),
        "event": event,
        "src_path": src,
        "dest_path": dst,
        "size_bytes": size,
        "permissions": perms,
        "type": ftype,
        "hash": h
    }

# ---------- watchdog mode ----------
if WD_OK:
    class Handler(FileSystemEventHandler):
        def on_created(self, e): self._log("created", e.src_path, None)
        def on_modified(self, e): self._log("modified", e.src_path, None)
        def on_deleted(self, e): self._log("deleted", e.src_path, None)
        def on_moved(self, e):    self._log("moved", e.src_path, getattr(e, "dest_path", None))
        def _log(self, evt, src, dst):
            if is_excluded(src): return
            if dst and is_excluded(dst): return
            p = evt_payload(evt, src, dst)
            if VERBOSE: print(f"[FS][{evt}] {src} -> {dst or ''} type={p['type']} hash={p['hash']}")
            log_jsonl(p)
else:
    Handler = None

# ---------- polling fallback ----------
def poll_paths():
    # simple mtime/size index
    index = {}
    follow = bool(CFG.get("file_scanner_follow_symlinks", False))
    while True:
        seen = set()
        for base in CFG.get("scan_locations", []):
            base = os.path.abspath(os.path.expanduser(base))
            for root, dirs, files in os.walk(base, followlinks=follow):
                for name in files:
                    path = os.path.join(root, name)
                    if is_excluded(path): continue
                    try:
                        st = os.stat(path)
                        cur = (st.st_mtime_ns, st.st_size)
                    except Exception:
                        continue
                    prev = index.get(path)
                    seen.add(path)
                    if prev is None:
                        log_jsonl(evt_payload("created", path))
                        if VERBOSE: print(f"[FS][created] {path}")
                    elif prev != cur:
                        log_jsonl(evt_payload("modified", path))
                        if VERBOSE: print(f"[FS][modified] {path}")
                    index[path] = cur
        # deletions
        for path in list(index.keys()):
            if path not in seen:
                log_jsonl(evt_payload("deleted", path))
                if VERBOSE: print(f"[FS][deleted] {path}")
                index.pop(path, None)
        time.sleep(2)

def main():
    print("[*] File watcher starting (log-only)...")
    if WD_OK and Handler is not None:
        obs = Observer()
        handler = Handler()
        for base in CFG.get("scan_locations", []):
            base = os.path.abspath(os.path.expanduser(base))
            obs.schedule(handler, base, recursive=True)
        obs.start()
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            obs.stop()
        obs.join()
    else:
        print("[*] watchdog not available; using polling fallback")
        poll_paths()

if __name__ == "__main__":
    main()
