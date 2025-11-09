# modules/network_monitor.py
import os, json, time, psutil, socket, sqlite3
from datetime import datetime, timezone

# ---- robust imports (works both as module & script) ----
try:
    from modules.net_ml import score_connection
except Exception:
    import sys
    sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
    from modules.net_ml import score_connection

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CONFIG_FILE = os.path.join(ROOT_DIR, "config.json")
IOC_DB = os.path.join(ROOT_DIR, "datasets", "ioc.db")
LOG_FILE = os.path.join(ROOT_DIR, "logs", "network_scanner.jsonl")

# ---------- config ----------
def load_config():
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except FileNotFoundError:
        cfg = {}
    cfg.setdefault("monitor_interval", 5)               # poll seconds
    cfg.setdefault("log_dir", "logs")
    cfg.setdefault("network_monitor_verbose", False)
    cfg.setdefault("network_rdns", True)
    cfg.setdefault("network_rdns_timeout", 1.0)
    cfg.setdefault("network_log_local_listen", True)
    cfg.setdefault("network_private_ignore", True)
    cfg.setdefault("network_log_cooldown_sec", 300)
    # ML toggles
    cfg.setdefault("network_ml_enabled", True)
    cfg.setdefault("network_ml_model", "models/net_lr.json")
    cfg.setdefault("network_ml_threshold", 0.65)
    return cfg

CFG = load_config()
VERBOSE = bool(CFG.get("network_monitor_verbose", False))
COOLDOWN = int(CFG.get("network_log_cooldown_sec", 300))
POLL = int(CFG.get("monitor_interval", 5))
ML_ENABLED = bool(CFG.get("network_ml_enabled", True))
ML_MODEL = os.path.join(ROOT_DIR, CFG.get("network_ml_model", "models/net_lr.json"))
ML_THRESH = float(CFG.get("network_ml_threshold", 0.65))

# ---------- utils ----------
def now_iso():
    return datetime.now(timezone.utc).isoformat() + "Z"

def log_jsonl(obj):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")

def is_private_ip(ip: str) -> bool:
    try:
        import ipaddress
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_loopback or addr.is_link_local
    except Exception:
        return False

def addr_to_pair(addr):
    """Return (ip, port) for psutil address structs or tuples; robust & safe."""
    if not addr:
        return (None, None)
    # psutil 5+ uses addr.ip / addr.port objects; older may be tuples
    try:
        ip = getattr(addr, "ip")
        port = getattr(addr, "port")
        if ip is not None:
            return (ip, port)
    except Exception:
        pass
    try:
        # treat as tuple-like
        ip = addr[0]
        port = addr[1] if len(addr) > 1 else None
        return (ip, port)
    except Exception:
        return (None, None)

# ---------- IOC store ----------
class IOCStore:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.db_mtime = None
        self.ips = set()
        self.domains = set()
        self.load()

    def load(self):
        self.ips.clear(); self.domains.clear()
        if not os.path.exists(self.db_path):
            self.db_mtime = None
            return
        conn = sqlite3.connect(self.db_path)
        try:
            cur = conn.cursor()
            try:
                for (ip,) in cur.execute("SELECT ip FROM ips"):
                    if ip: self.ips.add(ip)
            except sqlite3.OperationalError:
                pass
            try:
                for (d,) in cur.execute("SELECT domain FROM domains"):
                    if d: self.domains.add(d.lower().strip("."))
            except sqlite3.OperationalError:
                pass
        finally:
            conn.close()
        self.db_mtime = os.path.getmtime(self.db_path)

    def refresh_if_changed(self):
        if not os.path.exists(self.db_path):
            return
        m = os.path.getmtime(self.db_path)
        if self.db_mtime is None or m != self.db_mtime:
            self.load()

def domain_suffix_hit(hostname: str, ioc_domains: set[str]) -> bool:
    if not hostname:
        return False
    hn = hostname.lower().strip(".")
    if hn in ioc_domains: return True
    parts = hn.split(".")
    for i in range(1, len(parts)):
        if ".".join(parts[i:]) in ioc_domains:
            return True
    return False

IOCS = IOCStore(IOC_DB)

# ---------- rDNS cache ----------
class RDNSCache:
    def __init__(self, ttl=3600):
        self.ttl = ttl
        self.cache = {}  # ip -> (name or None, expires)

    def get(self, ip: str) -> str | None:
        if not ip:
            return None
        rec = self.cache.get(ip)
        now = time.time()
        if rec and rec[1] > now:
            return rec[0]
        name = None
        if bool(CFG.get("network_rdns", True)):
            try:
                name = socket.gethostbyaddr(ip)[0]
            except Exception:
                name = None
        self.cache[ip] = (name, now + self.ttl)
        return name

RDNS = RDNSCache(ttl=3600)

# ---------- state for cooldown ----------
LAST_SENT = {}  # key -> epoch

def should_emit(key: tuple) -> bool:
    now = time.time()
    last = LAST_SENT.get(key, 0)
    if (now - last) >= COOLDOWN:
        LAST_SENT[key] = now
        return True
    return False

# ---------- verdict ----------
def connection_status(ip: str, rdns: str | None) -> str:
    if ip and ip in IOCS.ips:
        return "IOC_IP"
    if rdns and domain_suffix_hit(rdns, IOCS.domains):
        return "IOC_DOMAIN"
    return "OK/Unknown"

# ---------- monitoring ----------
def monitor_once():
    IOCS.refresh_if_changed()
    conns = psutil.net_connections(kind='inet')
    hits = 0
    for c in conns:
        pid = c.pid
        l_ip, l_port = addr_to_pair(getattr(c, "laddr", None))
        r_ip, r_port = addr_to_pair(getattr(c, "raddr", None))
        status = getattr(c, "status", None)

        # filter locals if disabled
        if not r_ip:
            if not bool(CFG.get("network_log_local_listen", True)):
                continue
            if status not in ("LISTEN", "NONE"):
                continue

        # ignore private peers if asked
        if r_ip and bool(CFG.get("network_private_ignore", True)) and is_private_ip(r_ip):
            continue

        # process info (best-effort)
        name = exe = None
        try:
            if pid:
                p = psutil.Process(pid)
                name = p.name()
                exe = p.exe()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass

        rdns = RDNS.get(r_ip) if r_ip else None
        verdict = connection_status(r_ip, rdns)

        entry = {
            "timestamp": now_iso(),
            "pid": pid,
            "name": name,
            "exe": exe,
            "laddr": f"{l_ip}:{l_port}" if l_ip else None,
            "raddr": f"{r_ip}:{r_port}" if r_ip else None,
            "raddr_ip": r_ip,
            "raddr_port": r_port,
            "rdns": rdns,
            "state": status,
            "status": verdict
        }

        # ---- ML scoring (only if no IOC verdict) ----
        ml_block = None
        if ML_ENABLED and verdict == "OK/Unknown" and r_ip:
            try:
                prob, label, feats, contribs = score_connection(
                    r_ip, r_port, rdns, name, exe,
                    model_path=ML_MODEL, threshold=ML_THRESH
                )
                ml_block = {"score": round(prob,4), "label": label, "threshold": ML_THRESH, "top_contributors": contribs}
                if label == "Likely Suspicious Connection":
                    entry["status"] = verdict = "LIKELY_C2 (ML)"
            except Exception as e:
                ml_block = {"error": str(e)}
        if ml_block:
            entry["ml"] = ml_block

        # cooldown key: (pid, r_ip, r_port) or (pid, 'listen', l_port)
        key = (pid, r_ip or "listen", r_port or l_port)
        if should_emit(key) or verdict != "OK/Unknown":
            if VERBOSE or verdict != "OK/Unknown":
                core = f"{name or 'pid='+str(pid)} -> {r_ip}:{r_port}" if r_ip else (name or f'pid={pid}') + " (LISTEN)"
                extra = ""
                if ml_block and "score" in ml_block:
                    extra = f"  ML={ml_block['score']} ({ml_block['label']})"
                print(f"[NET][{verdict}] {core}  rdns={rdns or '-'}  state={status}{extra}")
            log_jsonl(entry)
            if verdict != "OK/Unknown":
                hits += 1
    return hits

def main():
    print("[*] Network monitor starting...")
    try:
        while True:
            _ = monitor_once()
            time.sleep(POLL)
    except KeyboardInterrupt:
        print("[*] Network monitor stopped.")

if __name__ == "__main__":
    main()
