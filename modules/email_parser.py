# modules/email_parser.py
import os
import re
import json
import hashlib
import sqlite3
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from email.message import EmailMessage
from urllib.parse import urlparse

# ---- Robust imports so it works both as module and as script ----
try:
    from modules.email_ml import score_email
    from modules.url_ml import score_url
except Exception:
    import sys
    sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
    from modules.email_ml import score_email
    from modules.url_ml import score_url

# ---- Paths / config ----
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CONFIG_FILE = os.path.join(ROOT_DIR, "config.json")
IOC_DB = os.path.join(ROOT_DIR, "datasets", "ioc.db")
EMAIL_DIR = os.path.join(ROOT_DIR, "datasets", "emails")
LOG_FILE = os.path.join(ROOT_DIR, "logs", "email_parser.jsonl")
STATE_FILE = os.path.join(ROOT_DIR, "logs", "email_parser_state.json")

def load_config():
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except FileNotFoundError:
        cfg = {}
    # base
    cfg.setdefault("email_dir", "datasets/emails")
    cfg.setdefault("log_dir", "logs")
    cfg.setdefault("monitor_interval", 60)
    cfg.setdefault("email_parser_verbose", False)
    cfg.setdefault("email_skip_seen", True)
    cfg.setdefault("email_max_bytes", 25 * 1024 * 1024)
    cfg.setdefault("email_scan_attachments", True)
    cfg.setdefault("email_extract_html_links", True)
    # email-level ML
    cfg.setdefault("email_ml_enabled", True)
    cfg.setdefault("email_ml_model", "models/email_lr.json")
    cfg.setdefault("email_ml_threshold", 0.65)
    # URL-level ML
    cfg.setdefault("url_ml_enabled", True)
    cfg.setdefault("url_ml_model", "models/url_lr.json")
    cfg.setdefault("url_ml_threshold", 0.70)
    return cfg

CFG = load_config()
VERBOSE = bool(CFG.get("email_parser_verbose", False))
EMAIL_DIR = os.path.join(ROOT_DIR, CFG.get("email_dir", "datasets/emails"))
MAX_BYTES = int(CFG.get("email_max_bytes", 25 * 1024 * 1024))
SCAN_ATTACH = bool(CFG.get("email_scan_attachments", True))
EXTRACT_HTML = bool(CFG.get("email_extract_html_links", True))

# ---- Utils ----
def now_iso():
    return datetime.now(timezone.utc).isoformat() + "Z"

def log_jsonl(obj):
    path = os.path.join(ROOT_DIR, CFG.get("log_dir", "logs"), "email_parser.jsonl")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")

def sha256(data: bytes) -> str:
    h = hashlib.sha256()
    h.update(data)
    return h.hexdigest()

URL_RE = re.compile(r"""(?i)\bhttps?://[^\s"'<>)]+""")

def extract_urls(text: str) -> list[str]:
    if not text:
        return []
    # de-dupe while preserving order
    return list(dict.fromkeys(URL_RE.findall(text)))

def strip_html(html: str) -> str:
    if not html:
        return ""
    no_tags = re.sub(r"(?is)<(script|style).*?</\1>", "", html)
    no_tags = re.sub(r"(?is)<[^>]+>", " ", no_tags)
    return re.sub(r"\s+", " ", no_tags).strip()

def domain_of(url: str) -> str | None:
    try:
        return urlparse(url).netloc.lower()
    except Exception:
        return None

# ---- IOC store ----
class IOCStore:
    def __init__(self, db_path):
        self.db_path = db_path
        self.db_mtime = None
        self.ips = set()
        self.domains = set()
        self.urls = set()
        self.hashes = set()
        self.load()

    def load(self):
        self.ips.clear(); self.domains.clear(); self.urls.clear(); self.hashes.clear()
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
            try:
                for (u,) in cur.execute("SELECT url FROM urls"):
                    if u: self.urls.add(u)
            except sqlite3.OperationalError:
                pass
            try:
                for (h,) in cur.execute("SELECT hash FROM hashes"):
                    if h: self.hashes.add(h)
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

IOCS = IOCStore(IOC_DB)

# ---- skip-seen state ----
def load_state():
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            st = json.load(f)
            return st if isinstance(st, dict) else {}
    except Exception:
        return {}

def save_state(st: dict):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    try:
        with open(STATE_FILE, "w", encoding="utf-8") as f:
            json.dump(st, f, ensure_ascii=False, separators=(",", ":"))
    except Exception:
        pass

STATE = load_state()

def should_skip(path: str) -> bool:
    if not CFG.get("email_skip_seen", True):
        return False
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return False
    cur = {"size": st.st_size, "mtime_ns": getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))}
    old = STATE.get(path)
    return bool(old and old.get("size") == cur["size"] and old.get("mtime_ns") == cur["mtime_ns"])

def remember(path: str):
    try:
        st = os.stat(path)
        STATE[path] = {"size": st.st_size, "mtime_ns": getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))}
    except FileNotFoundError:
        pass

# ---- parsing helpers ----
def parse_email_file(path: str) -> EmailMessage | None:
    try:
        if os.path.getsize(path) > MAX_BYTES:
            log_jsonl({"timestamp": now_iso(), "event": "skip_large_email", "path": path, "size": os.path.getsize(path)})
            return None
        with open(path, "rb") as f:
            return BytesParser(policy=policy.default).parse(f)
    except Exception as e:
        log_jsonl({"timestamp": now_iso(), "event": "parse_error", "path": path, "error": str(e)})
        return None

def get_text_parts(msg: EmailMessage) -> tuple[str, str]:
    text_plain = ""
    html_text = ""
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype == "text/plain":
                try:
                    text_plain += part.get_content()
                except Exception:
                    pass
            elif ctype == "text/html" and EXTRACT_HTML:
                try:
                    html_text += strip_html(part.get_content())
                except Exception:
                    pass
    else:
        ctype = msg.get_content_type()
        try:
            if ctype == "text/plain":
                text_plain = msg.get_content()
            elif ctype == "text/html" and EXTRACT_HTML:
                html_text = strip_html(msg.get_content())
        except Exception:
            pass
    return text_plain.strip(), html_text.strip()

def iter_attachments(msg: EmailMessage):
    for part in msg.walk():
        if part.is_multipart():
            continue
        cdispo = (part.get("Content-Disposition") or "").lower()
        if "attachment" in cdispo or (part.get_filename() and part.get_content_disposition() == "attachment"):
            yield part

def summarize_headers(msg: EmailMessage) -> dict:
    return {
        "from": msg.get("From"),
        "to": msg.get("To"),
        "subject": msg.get("Subject"),
        "date": msg.get("Date"),
        "message_id": msg.get("Message-ID"),
        "reply_to": msg.get("Reply-To"),
        "received": msg.get_all("Received", []),
    }

# ---- IOC checks ----
def domain_suffix_hit(hostname: str, ioc_domains: set[str]) -> bool:
    if not hostname:
        return False
    hn = hostname.lower().strip(".")
    if hn in ioc_domains:
        return True
    parts = hn.split(".")
    for i in range(1, len(parts)):
        if ".".join(parts[i:]) in ioc_domains:
            return True
    return False

def ioc_eval(urls: list[str], attach_hashes: list[str]) -> tuple[str, list[dict]]:
    matches = []
    # exact URL
    for u in urls:
        if u in IOCS.urls:
            matches.append({"type": "url", "value": u, "via": "url_exact"})
    # domain suffix match
    for u in urls:
        d = domain_of(u)
        if d and domain_suffix_hit(d, IOCS.domains):
            matches.append({"type": "domain", "value": d, "via": "url_domain"})
    # attachment hashes
    for h in attach_hashes:
        if h in IOCS.hashes:
            matches.append({"type": "hash", "value": h, "via": "attachment"})
    status = "MALICIOUS" if any(m["type"] in ("url", "domain", "hash") for m in matches) else "OK/Unknown"
    return status, matches

# ---- main processing ----
def process_email(path: str):
    """
    Parse one .eml file, extract URLs & attachments, run IOC checks,
    email-level ML, and per-URL ML; log JSONL and print concise hits.
    """
    IOCS.refresh_if_changed()
    msg = parse_email_file(path)
    if msg is None:
        return 0

    headers = summarize_headers(msg)
    text_plain, text_html = get_text_parts(msg)
    body_text = "\n".join([t for t in (text_plain, text_html) if t])

    # URLs (deduped)
    urls = list(dict.fromkeys(extract_urls(body_text)))

    # Attachments → SHA256
    attachments = []
    attach_hashes = []
    if SCAN_ATTACH:
        for part in iter_attachments(msg):
            try:
                payload = part.get_content()
                if isinstance(payload, str):
                    payload = payload.encode(part.get_content_charset() or "utf-8", errors="ignore")
                data = payload or b""
                h = hashlib.sha256(data).hexdigest()
                attach_hashes.append(h)
                attachments.append({
                    "filename": part.get_filename(),
                    "content_type": part.get_content_type(),
                    "size": len(data),
                    "sha256": h
                })
            except Exception as e:
                attachments.append({"filename": part.get_filename(), "error": str(e)})

    # IOCs
    status, matches = ioc_eval(urls, attach_hashes)

    # Email-level ML
    ml_block = None
    if bool(CFG.get("email_ml_enabled", True)):
        prob, label, feats, contribs = score_email(
            headers, urls, body_text, attachments,
            model_path=os.path.join(ROOT_DIR, CFG.get("email_ml_model", "models/email_lr.json")),
            threshold=float(CFG.get("email_ml_threshold", 0.65))
        )
        ml_block = {
            "score": round(prob, 4),
            "label": label,
            "threshold": float(CFG.get("email_ml_threshold", 0.65)),
            "top_contributors": contribs
        }

    # Per-URL ML
    url_ml_block = None
    high_urls = []
    if bool(CFG.get("url_ml_enabled", True)) and urls:
        url_scores = []
        url_ml_threshold = float(CFG.get("url_ml_threshold", 0.70))
        for u in urls:
            try:
                prob_u, label_u, _, contribs_u = score_url(
                    u,
                    model_path=os.path.join(ROOT_DIR, CFG.get("url_ml_model", "models/url_lr.json")),
                    threshold=url_ml_threshold
                )
                rec = {"url": u, "score": round(prob_u, 4), "label": label_u, "top": contribs_u}
                url_scores.append(rec)
                if prob_u >= url_ml_threshold:
                    high_urls.append(rec)
            except Exception as e:
                url_scores.append({"url": u, "error": str(e)})
        high_urls.sort(key=lambda r: r.get("score", 0.0), reverse=True)
        url_ml_block = {"threshold": url_ml_threshold, "scores": url_scores, "high": high_urls[:5]}

    # Escalate status if no IOC but ML thinks it's bad
    if status == "OK/Unknown":
        email_high = bool(ml_block and ml_block.get("label") == "Likely Phish")
        url_high = bool(high_urls)
        if email_high and url_high:
            status = "LIKELY_PHISH (ML+URL-ML)"
        elif email_high:
            status = "LIKELY_PHISH (ML)"
        elif url_high:
            status = "LIKELY_PHISH (URL-ML)"

    # Log entry
    entry = {
        "timestamp": now_iso(),
        "path": path,
        "headers": headers,
        "urls": urls,
        "attachments": attachments,
        "ioc_matches": matches,
        "status": status
    }
    if ml_block:
        entry["ml"] = ml_block
    if url_ml_block:
        entry["url_ml"] = url_ml_block

    # Console output (quiet unless interesting or verbose)
    if VERBOSE or status != "OK/Unknown":
        base = os.path.basename(path)
        line = f"[EMAIL][{status}] {base}  URLs={len(urls)}  Attachments={len(attachments)}"
        if ml_block:
            line += f"  ML={ml_block['score']} ({ml_block['label']})"
        if url_ml_block and url_ml_block.get("high"):
            topu = url_ml_block["high"][0]
            line += f"  URL-ML top={topu['score']} ({topu.get('label','')})"
        print(line)
        for m in matches[:5]:
            print(f"   IOC {m['type']}: {m['value']} ({m['via']})")
        if url_ml_block and url_ml_block.get("high"):
            topu = url_ml_block["high"][0]
            for c in (topu.get("top") or [])[:5]:
                print(f"   URL-ML +{c.get('contribution')}: {c.get('feature')} — {topu['url']}")

    log_jsonl(entry)
    return 1 if (status != "OK/Unknown") else 0

def run_once():
    os.makedirs(EMAIL_DIR, exist_ok=True)
    hits = 0
    for name in sorted(os.listdir(EMAIL_DIR)):
        if not name.lower().endswith(".eml"):
            continue
        path = os.path.join(EMAIL_DIR, name)
        if should_skip(path):
            continue
        hits += process_email(path)
        remember(path)
    save_state(STATE)
    return hits

def main():
    print("[*] Email parser starting...")
    hits = run_once()
    print(f"[*] Email parser finished. Hits: {hits}")

if __name__ == "__main__":
    main()
