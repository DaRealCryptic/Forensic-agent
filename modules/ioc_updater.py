# modules/ioc_updater.py
import os
import json
import sqlite3
import logging
from datetime import datetime, timezone, timedelta
from urllib.parse import urlparse
import ipaddress
import requests

from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# ---------------- Paths & constants ----------------
BASE_DIR  = os.path.dirname(__file__)                      # .../modules
ROOT_DIR  = os.path.abspath(os.path.join(BASE_DIR, ".."))  # project root
DB_FILE   = os.path.join(ROOT_DIR, "datasets", "ioc.db")
CONFIG_FN = os.path.join(ROOT_DIR, "config.json")
LOG_FILE  = os.path.join(ROOT_DIR, "logs", "ioc_updater.log")

# Abuse.ch endpoints
FEODO_URL         = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
URLHAUS_RECENT    = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
MALWAREBAZAAR_API = "https://mb-api.abuse.ch/api/v1/"
THREATFOX_API     = "https://threatfox-api.abuse.ch/api/v1/"

# Phishing endpoints (public/community)
OPENPHISH_FEED = "https://openphish.com/feed.txt"  # optional, community feed

# ---------------- Logging ----------------
os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
logging.basicConfig(
    filename=LOG_FILE,
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)
console = logging.StreamHandler()
console.setLevel(logging.INFO)
logging.getLogger().addHandler(console)

# ---------------- Helpers ----------------
def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

def domain_of(url: str) -> str | None:
    try:
        return urlparse(url).netloc
    except Exception:
        return None

def session_with_retries():
    s = requests.Session()
    retries = Retry(
        total=4, connect=4, read=4, backoff_factor=0.6,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET", "POST"]
    )
    s.mount("http://", HTTPAdapter(max_retries=retries))
    s.mount("https://", HTTPAdapter(max_retries=retries))
    s.headers.update({"User-Agent": "forensic-agent/1.1"})
    return s

S = session_with_retries()

def load_config():
    with open(CONFIG_FN, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    # defaults
    cfg.setdefault("ioc_feeds", {})
    cfg.setdefault("api_keys", {})
    cfg.setdefault("malwarebazaar_selector", "100")
    cfg.setdefault("threatfox_days", 7)
    cfg.setdefault("retention_days", {"urls": 30, "domains": 180, "ips": 180, "hashes": 365})
    cfg.setdefault("malwarebazaar_signatures", ["AgentTesla", "RedLine", "Remcos"])
    cfg.setdefault("malwarebazaar_sig_limit", 500)
    cfg.setdefault("bcl_files", [])  # list of local files with IPs (text or CSV)
    cfg.setdefault("local_seed_files", [])
    return cfg

CONFIG  = load_config()
FEEDS   = CONFIG["ioc_feeds"]
API     = CONFIG["api_keys"]
LOCAL_SEED_FILES = list(CONFIG.get("local_seed_files", []))

ENV_KEY_MAP = {
    "abusech": "ABUSECH_API_KEY",
    "urlhaus": "URLHAUS_API_KEY",
    "malwarebazaar": "MALWAREBAZAAR_API_KEY",
    "threatfox": "THREATFOX_API_KEY",
    "phishtank": "PHISHTANK_API_KEY",
}

def resolve_api_key(name: str) -> str:
    env_var = ENV_KEY_MAP.get(name)
    if env_var:
        env_val = os.environ.get(env_var)
        if env_val:
            return env_val.strip()
    cfg_val = (API.get(name) or "").strip()
    return cfg_val

# one Abuse.ch key is enough for URLhaus/MBZ/ThreatFox
ABUSECH_KEY = ""
for alias in ("abusech", "urlhaus", "malwarebazaar", "threatfox"):
    ABUSECH_KEY = resolve_api_key(alias)
    if ABUSECH_KEY:
        break

PHISHTANK_KEY = resolve_api_key("phishtank")

PHISHTANK_URL = (
    f"http://data.phishtank.com/data/{PHISHTANK_KEY}/online-valid.json"
    if PHISHTANK_KEY else
    "http://data.phishtank.com/data/online-valid.json"
)

THREATFOX_DAYS         = max(1, min(7, int(CONFIG.get("threatfox_days", 7))))
MALWAREBAZAAR_SELECTOR = str(CONFIG.get("malwarebazaar_selector", "100"))
MBZ_SIGNATURES         = list(CONFIG.get("malwarebazaar_signatures", []))
MBZ_SIG_LIMIT          = int(CONFIG.get("malwarebazaar_sig_limit", 500))
RETENTION              = CONFIG.get("retention_days", {})
BCL_FILES              = list(CONFIG.get("bcl_files", []))

# ---------------- DB schema & migration ----------------
def _configure_db(conn: sqlite3.Connection):
    # Pragmas for better durability/perf on SQLite
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.execute("PRAGMA foreign_keys=OFF")

def _ensure_columns(conn: sqlite3.Connection, table: str, need: dict[str, str]):
    cur = conn.execute(f"PRAGMA table_info({table})")
    have = {row[1] for row in cur.fetchall()}  # colname at index 1
    for col, typ in need.items():
        if col not in have:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {typ}")

def _ensure_indexes(conn: sqlite3.Connection):
    # Primary keys exist; add helpful secondary index on urls(domain)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_urls_domain ON urls(domain)")

def init_db():
    os.makedirs(os.path.join(ROOT_DIR, "datasets"), exist_ok=True)
    conn = sqlite3.connect(DB_FILE)
    _configure_db(conn)
    cur = conn.cursor()

    cur.execute("""CREATE TABLE IF NOT EXISTS urls(
        url TEXT PRIMARY KEY,
        domain TEXT,
        source TEXT,
        first_seen TEXT,
        last_seen TEXT
    )""")
    cur.execute("""CREATE TABLE IF NOT EXISTS domains(
        domain TEXT PRIMARY KEY,
        source TEXT,
        first_seen TEXT,
        last_seen TEXT
    )""")
    cur.execute("""CREATE TABLE IF NOT EXISTS ips(
        ip TEXT PRIMARY KEY,
        source TEXT,
        first_seen TEXT,
        last_seen TEXT
    )""")
    cur.execute("""CREATE TABLE IF NOT EXISTS hashes(
        hash TEXT PRIMARY KEY,
        hash_type TEXT,
        source TEXT,
        first_seen TEXT,
        last_seen TEXT
    )""")

    # Migrate legacy malware_samples → hashes
    cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='malware_samples'")
    if cur.fetchone():
        logging.info("Migrating legacy 'malware_samples' → 'hashes' ...")
        cur.execute("""
            INSERT OR IGNORE INTO hashes(hash, hash_type, source, first_seen, last_seen)
            SELECT hash, hash_type, source, first_seen, first_seen
            FROM malware_samples
        """)
        cur.execute("DROP TABLE malware_samples")

    # Ensure columns in case DB pre-existed without last_seen
    _ensure_columns(conn, "urls",    {"last_seen": "TEXT"})
    _ensure_columns(conn, "domains", {"last_seen": "TEXT"})
    _ensure_columns(conn, "ips",     {"last_seen": "TEXT"})
    _ensure_columns(conn, "hashes",  {"last_seen": "TEXT"})
    _ensure_indexes(conn)

    conn.commit()
    conn.close()

def upsert(conn, table, key_col, row):
    # Ensure both timestamps exist
    if "first_seen" not in row:
        row["first_seen"] = now_iso()
    if "last_seen" not in row:
        row["last_seen"] = row["first_seen"]
    cols = list(row.keys())
    placeholders = ",".join("?" for _ in cols)
    # Keep earliest first_seen; always refresh last_seen; update source
    update_clause = ",".join([
        "first_seen = CASE WHEN excluded.first_seen < first_seen OR first_seen IS NULL THEN excluded.first_seen ELSE first_seen END",
        "last_seen  = excluded.last_seen",
        "source     = excluded.source"
    ])
    sql = (
        f"INSERT INTO {table}({','.join(cols)}) VALUES({placeholders}) "
        f"ON CONFLICT({key_col}) DO UPDATE SET {update_clause}"
    )
    conn.execute(sql, [row[c] for c in cols])

# ---------------- Feed: Feodo ----------------
def fetch_feodo():
    if not FEEDS.get("feodo_tracker", True):
        return
    logging.info("Feodo: fetching")
    try:
        r = S.get(FEODO_URL, timeout=60)
        r.raise_for_status()
        data = r.json()
    except Exception as e:
        logging.warning(f"Feodo fetch failed: {e}")
        return

    ts = now_iso()
    new = 0
    with sqlite3.connect(DB_FILE) as conn:
        _configure_db(conn)
        for item in data:
            ip = item.get("ip_address")
            if not ip:
                continue
            upsert(conn, "ips", "ip", {"ip": ip, "source": "abusech_feodo", "first_seen": ts, "last_seen": ts})
            new += 1
    logging.info(f"Feodo: upserted {new} IPs")

# ---------------- Feed: URLhaus ----------------
def fetch_urlhaus():
    if not FEEDS.get("urlhaus", True):
        return
    if not ABUSECH_KEY:
        logging.warning("URLhaus: missing Auth-Key; skipping")
        return

    logging.info("URLhaus: fetching recent")
    try:
        r = S.get(URLHAUS_RECENT, headers={"Auth-Key": ABUSECH_KEY}, timeout=60)
        r.raise_for_status()
        payload = r.json()
    except Exception as e:
        logging.error(f"URLhaus error: {e}")
        return

    ts = now_iso()
    n_url = n_dom = n_ip = 0
    with sqlite3.connect(DB_FILE) as conn:
        _configure_db(conn)
        for e in payload.get("urls", []):
            url = e.get("url")
            if not url:
                continue
            host = domain_of(url)

            upsert(conn, "urls", "url", {
                "url": url, "domain": host, "source": "urlhaus",
                "first_seen": ts, "last_seen": ts
            })
            n_url += 1

            if host:
                try:
                    ipaddress.ip_address(host)
                    upsert(conn, "ips", "ip", {"ip": host, "source": "urlhaus", "first_seen": ts, "last_seen": ts})
                    n_ip += 1
                except ValueError:
                    upsert(conn, "domains", "domain", {"domain": host, "source": "urlhaus", "first_seen": ts, "last_seen": ts})
                    n_dom += 1

    logging.info(f"URLhaus: upserted {n_url} URLs, {n_dom} domains, {n_ip} IPs")

# ---------------- Feed: MalwareBazaar (recent) ----------------
def fetch_malwarebazaar_recent():
    if not FEEDS.get("malwarebazaar", True):
        return
    if not ABUSECH_KEY:
        logging.warning("MalwareBazaar: missing Auth-Key; skipping")
        return

    preferred = []
    if MALWAREBAZAAR_SELECTOR:
        preferred.append(str(MALWAREBAZAAR_SELECTOR))
    preferred.extend(["100", "time"])

    payload = None
    for selector in preferred:
        try:
            logging.info(f"MalwareBazaar: fetching selector={selector}")
            r = S.post(
                MALWAREBAZAAR_API,
                headers={"Auth-Key": ABUSECH_KEY},
                data={"query": "get_recent", "selector": selector},
                timeout=90
            )
            r.raise_for_status()
            p = r.json()
            if p and p.get("data"):
                payload = p
                logging.info(f"MalwareBazaar: selector={selector} returned {len(p['data'])} rows")
                break
            else:
                logging.info(f"MalwareBazaar: selector={selector} status={p.get('query_status')}")
        except Exception as e:
            logging.warning(f"MalwareBazaar: selector {selector} failed: {e}")

    if not payload:
        logging.warning("MalwareBazaar: no recent data")
        return

    ts = now_iso()
    new = 0
    with sqlite3.connect(DB_FILE) as conn:
        _configure_db(conn)
        for s in payload.get("data") or []:
            h = s.get("sha256_hash") or s.get("hash")
            if not h:
                continue
            upsert(conn, "hashes", "hash", {
                "hash": h, "hash_type": "sha256", "source": "malwarebazaar",
                "first_seen": ts, "last_seen": ts
            })
            new += 1
    logging.info(f"MalwareBazaar (recent): upserted {new} hashes")

# ---------------- Feed: MalwareBazaar (by signature) ----------------
def fetch_malwarebazaar_by_signature(signatures=None, limit=500):
    if not FEEDS.get("malwarebazaar", True):
        return
    if not ABUSECH_KEY:
        logging.warning("MalwareBazaar sig: missing Auth-Key; skipping")
        return

    if not signatures:
        signatures = MBZ_SIGNATURES
    limit = max(10, min(5000, int(limit or MBZ_SIG_LIMIT)))

    if not signatures:
        return

    logging.info(f"MalwareBazaar: fetching by signatures={signatures} limit={limit}")
    ts = now_iso()
    added = 0
    with sqlite3.connect(DB_FILE) as conn:
        _configure_db(conn)
        for sig in signatures:
            try:
                r = S.post(
                    MALWAREBAZAAR_API,
                    headers={"Auth-Key": ABUSECH_KEY},
                    data={"query": "get_siginfo", "signature": sig, "limit": str(limit)},
                    timeout=120
                )
                r.raise_for_status()
                payload = r.json()
                for s in payload.get("data") or []:
                    h = s.get("sha256_hash")
                    if not h:
                        continue
                    upsert(conn, "hashes", "hash", {
                        "hash": h, "hash_type": "sha256", "source": "malwarebazaar",
                        "first_seen": ts, "last_seen": ts
                    })
                    added += 1
            except Exception as e:
                logging.warning(f"MalwareBazaar get_siginfo {sig} failed: {e}")
    logging.info(f"MalwareBazaar (sig): upserted {added} hashes")

# ---------------- Feed: ThreatFox ----------------
def fetch_threatfox():
    if not FEEDS.get("threatfox", True):
        return
    if not ABUSECH_KEY:
        logging.warning("ThreatFox: missing Auth-Key; skipping")
        return

    logging.info(f"ThreatFox: fetching get_iocs days={THREATFOX_DAYS}")
    try:
        r = S.post(
            THREATFOX_API,
            headers={"Auth-Key": ABUSECH_KEY},
            json={"query": "get_iocs", "days": THREATFOX_DAYS},
            timeout=120
        )
        r.raise_for_status()
        payload = r.json()
    except Exception as e:
        logging.error(f"ThreatFox error: {e}")
        return

    ts = now_iso()
    n_ip = n_dom = n_hash = n_url = 0
    with sqlite3.connect(DB_FILE) as conn:
        _configure_db(conn)
        for d in payload.get("data") or []:
            ioc = d.get("ioc")
            t   = (d.get("ioc_type") or "").lower()
            if not ioc or not t:
                continue

            if t == "ip":
                upsert(conn, "ips", "ip", {"ip": ioc, "source": "threatfox", "first_seen": ts, "last_seen": ts})
                n_ip += 1

            elif t == "domain":
                upsert(conn, "domains", "domain", {"domain": ioc, "source": "threatfox", "first_seen": ts, "last_seen": ts})
                n_dom += 1

            elif t in ("md5", "sha1", "sha256", "sha512"):
                upsert(conn, "hashes", "hash", {
                    "hash": ioc, "hash_type": t, "source": "threatfox",
                    "first_seen": ts, "last_seen": ts
                })
                n_hash += 1

            elif t == "url":
                host = domain_of(ioc)
                upsert(conn, "urls", "url", {"url": ioc, "domain": host, "source": "threatfox", "first_seen": ts, "last_seen": ts})
                n_url += 1
                if host:
                    try:
                        ipaddress.ip_address(host)
                        upsert(conn, "ips", "ip", {"ip": host, "source": "threatfox", "first_seen": ts, "last_seen": ts})
                        n_ip += 1
                    except ValueError:
                        upsert(conn, "domains", "domain", {"domain": host, "source": "threatfox", "first_seen": ts, "last_seen": ts})
                        n_dom += 1

    logging.info(f"ThreatFox: {n_ip} IPs, {n_dom} domains, {n_hash} hashes, {n_url} URLs")

# ---------------- Feed: PhishTank ----------------
def fetch_phishtank():
    if not FEEDS.get("phishtank", True):
        return
    logging.info("PhishTank: fetching")

    # Build a small fallback chain. Personalized first (if key), then public.
    candidates = []
    if PHISHTANK_KEY:
        candidates.append(f"http://data.phishtank.com/data/{PHISHTANK_KEY}/online-valid.json")
        candidates.append(f"https://data.phishtank.com/data/{PHISHTANK_KEY}/online-valid.json")
    candidates.extend([
        "https://phishtank.org/data/online-valid.json",
        "https://data.phishtank.com/data/online-valid.json",
        "http://data.phishtank.com/data/online-valid.json"
    ])

    data = None
    last_err = None
    for url in candidates:
        try:
            r = S.get(url, timeout=180)
            r.raise_for_status()
            data = r.json()
            logging.info(f"PhishTank: ok via {url}")
            break
        except Exception as e:
            last_err = e
            logging.warning(f"PhishTank fallback failed at {url}: {e}")

    if data is None:
        logging.error(f"PhishTank error: {last_err}")
        return

    ts = now_iso()
    n_url = n_dom = n_ip = 0
    with sqlite3.connect(DB_FILE) as conn:
        _configure_db(conn)
        for e in data:
            url = e.get("url") or e.get("phish_detail_url")
            if not url:
                continue
            host = domain_of(url)
            upsert(conn, "urls", "url", {"url": url, "domain": host, "source": "phishtank",
                                         "first_seen": ts, "last_seen": ts})
            n_url += 1
            if host:
                try:
                    ipaddress.ip_address(host)
                    upsert(conn, "ips", "ip", {"ip": host, "source": "phishtank",
                                               "first_seen": ts, "last_seen": ts})
                    n_ip += 1
                except ValueError:
                    upsert(conn, "domains", "domain", {"domain": host, "source": "phishtank",
                                                       "first_seen": ts, "last_seen": ts})
                    n_dom += 1
    logging.info(f"PhishTank: {n_url} URLs, {n_dom} domains, {n_ip} IPs")

# ---------------- Feed: OpenPhish (community) ----------------
def fetch_openphish():
    if not FEEDS.get("openphish", False):
        return
    logging.info("OpenPhish: fetching (community feed)")
    try:
        r = S.get(OPENPHISH_FEED, timeout=90)
        r.raise_for_status()
        lines = [ln.strip() for ln in r.text.splitlines() if ln.strip() and not ln.startswith("#")]
    except Exception as e:
        logging.error(f"OpenPhish error: {e}")
        return

    ts = now_iso()
    n_url = n_dom = n_ip = 0
    with sqlite3.connect(DB_FILE) as conn:
        _configure_db(conn)
        for url in lines:
            host = domain_of(url)
            upsert(conn, "urls", "url", {"url": url, "domain": host, "source": "openphish", "first_seen": ts, "last_seen": ts})
            n_url += 1
            if host:
                try:
                    ipaddress.ip_address(host)
                    upsert(conn, "ips", "ip", {"ip": host, "source": "openphish", "first_seen": ts, "last_seen": ts})
                    n_ip += 1
                except ValueError:
                    upsert(conn, "domains", "domain", {"domain": host, "source": "openphish", "first_seen": ts, "last_seen": ts})
                    n_dom += 1
    logging.info(f"OpenPhish: {n_url} URLs, {n_dom} domains, {n_ip} IPs")

def update_feodo():
    """Backward-compatible alias for scripts/run_agent.py."""
    fetch_feodo()

def update_urlhaus():
    """Backward-compatible alias for scripts/run_agent.py."""
    fetch_urlhaus()

def update_malwarebazaar():
    """Backward-compatible alias that runs both recent and signature pulls."""
    fetch_malwarebazaar_recent()
    fetch_malwarebazaar_by_signature(MBZ_SIGNATURES, MBZ_SIG_LIMIT)

def import_seed_file(path: str, source_name: str):
    if not os.path.exists(path):
        logging.info(f"Seed file not found: {path}")
        return
    try:
        with open(path, "r", encoding="utf-8") as f:
            payload = json.load(f)
    except Exception as e:
        logging.error(f"Failed to read seed file {path}: {e}")
        return

    ts = now_iso()
    with sqlite3.connect(DB_FILE) as conn:
        _configure_db(conn)
        for ip in payload.get("ips", []):
            ip = (ip or "").strip()
            if not ip:
                continue
            upsert(conn, "ips", "ip", {"ip": ip, "source": source_name, "first_seen": ts, "last_seen": ts})
        for domain in payload.get("domains", []):
            domain = (domain or "").strip().lower().strip(".")
            if not domain:
                continue
            upsert(conn, "domains", "domain", {"domain": domain, "source": source_name,
                                               "first_seen": ts, "last_seen": ts})
        for url in payload.get("urls", []):
            url = (url or "").strip()
            if not url:
                continue
            host = domain_of(url)
            upsert(conn, "urls", "url", {"url": url, "domain": host, "source": source_name,
                                         "first_seen": ts, "last_seen": ts})
        for entry in payload.get("hashes", []):
            if isinstance(entry, dict):
                hash_value = entry.get("hash") or entry.get("value")
                hash_type = entry.get("hash_type") or entry.get("type") or "sha256"
            else:
                hash_value = str(entry)
                hash_type = "sha256"
            hash_value = (hash_value or "").strip()
            if not hash_value:
                continue
            upsert(conn, "hashes", "hash", {"hash": hash_value, "hash_type": hash_type,
                                            "source": source_name, "first_seen": ts, "last_seen": ts})
    logging.info(f"Seed import {source_name}: loaded IOCs from {path}")

def import_seed_files():
    for fp in LOCAL_SEED_FILES:
        target = os.path.join(ROOT_DIR, fp) if not os.path.isabs(fp) else fp
        source_name = f"seed::{os.path.basename(fp) or 'local'}"
        import_seed_file(target, source_name)

# ---------------- Import: BCL / external IP lists ----------------
def import_ip_list(path, source_name="external_bcl"):
    if not os.path.exists(path):
        logging.info(f"{source_name}: file not found: {path}")
        return
    ts = now_iso()
    added = 0
    with sqlite3.connect(DB_FILE) as conn, open(path, "r", encoding="utf-8", errors="ignore") as f:
        _configure_db(conn)
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            ip = line.split(",")[0].split()[0]
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            upsert(conn, "ips", "ip", {"ip": ip, "source": source_name, "first_seen": ts, "last_seen": ts})
            added += 1
    logging.info(f"{source_name}: imported {added} IPs from {path}")

def import_bcl_files():
    for fp in BCL_FILES:
        import_ip_list(fp, source_name="spamhaus_bcl")

# ---------------- Housekeeping ----------------
def backfill_last_seen():
    """Ensure last_seen is populated for legacy rows."""
    with sqlite3.connect(DB_FILE) as conn:
        for table in ("ips", "domains", "urls", "hashes"):
            conn.execute(
                f"UPDATE {table} SET last_seen = first_seen "
                f"WHERE (last_seen IS NULL OR last_seen = '') AND first_seen IS NOT NULL"
            )
        conn.commit()

def apply_retention():
    """Delete stale rows by last_seen, then VACUUM outside a transaction."""
    if not RETENTION:
        return

    now_dt = datetime.now(timezone.utc)
    deleted = 0

    # Delete inside a normal transaction
    with sqlite3.connect(DB_FILE) as conn:
        for table, days in RETENTION.items():
            try:
                days = int(days)
            except Exception:
                continue
            cutoff = (now_dt - timedelta(days=days)).isoformat()
            cur = conn.execute(f"DELETE FROM {table} WHERE last_seen < ?", (cutoff,))
            deleted += cur.rowcount
        conn.commit()

    # VACUUM in a new autocommit connection (cannot run inside a tx)
    conn = sqlite3.connect(DB_FILE, isolation_level=None)
    try:
        conn.execute("VACUUM")
    finally:
        conn.close()

    if deleted:
        logging.info(f"Retention: removed {deleted} old rows")

# ---------------- Main ----------------
def update_all():
    init_db()
    # Feeds
    for fn in (
        fetch_feodo,
        fetch_urlhaus,
        fetch_malwarebazaar_recent,
        fetch_malwarebazaar_by_signature,  # top-up hashes by family
        fetch_threatfox,
        fetch_phishtank,
        fetch_openphish
    ):
        try:
            if fn is fetch_malwarebazaar_by_signature:
                fn(MBZ_SIGNATURES, MBZ_SIG_LIMIT)
            else:
                fn()
        except Exception as e:
            logging.exception(f"Feed error in {fn.__name__}: {e}")

    # Seed files (offline/local augmentation)
    try:
        import_seed_files()
    except Exception as e:
        logging.exception(f"Seed import failed: {e}")

    # Optional: import curated C2 IPs from local BCL files (if any)
    try:
        import_bcl_files()
    except Exception as e:
        logging.exception(f"BCL import failed: {e}")

    # Retention / housekeeping
    try:
        backfill_last_seen()
        apply_retention()
    except Exception as e:
        logging.exception(f"Retention failed: {e}")

if __name__ == "__main__":
    update_all()
