# modules/email_ingest_imap.py
import os, json, imaplib, email, time
from datetime import datetime, timezone, timedelta

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CONFIG_FILE = os.path.join(ROOT_DIR, "config.json")
EMAIL_DIR = os.path.join(ROOT_DIR, "datasets", "emails")
LOG_FILE = os.path.join(ROOT_DIR, "logs", "email_ingest_imap.jsonl")
STATE_FILE = os.path.join(ROOT_DIR, "logs", "email_ingest_state.json")

def now_iso():
    return datetime.now(timezone.utc).isoformat() + "Z"

def log_jsonl(obj):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")

def load_cfg():
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except FileNotFoundError:
        cfg = {}
    cfg.setdefault("imap_enabled", False)
    cfg.setdefault("imap_host", "")
    cfg.setdefault("imap_port", 993)
    cfg.setdefault("imap_ssl", True)
    cfg.setdefault("imap_user", "")
    # DO NOT store password in config. Use environment variable:
    cfg.setdefault("imap_password_env", "IMAP_PASSWORD")
    cfg.setdefault("imap_mailbox", "INBOX")
    cfg.setdefault("imap_since_days", 14)
    cfg.setdefault("imap_mark_seen", False)   # default: leave UNSEEN
    cfg.setdefault("imap_batch_limit", 200)   # fetch at most N per run
    cfg.setdefault("email_dir", "datasets/emails")
    return cfg

CFG = load_cfg()
EMAIL_DIR = os.path.join(ROOT_DIR, CFG.get("email_dir", "datasets/emails"))

def load_state():
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            st = json.load(f)
            return st if isinstance(st, dict) else {}
    except Exception:
        return {}

def save_state(st: dict):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False, separators=(",", ":"))

STATE = load_state()

def _imap_login():
    host = CFG.get("imap_host", "")
    port = int(CFG.get("imap_port", 993))
    user = CFG.get("imap_user", "")
    pw_env = CFG.get("imap_password_env", "IMAP_PASSWORD")
    pw = os.environ.get(pw_env, "")

    missing = []
    if not host: missing.append("imap_host")
    if not user: missing.append("imap_user")
    if not pw:   missing.append(f"env:{pw_env}")
    if missing:
        raise RuntimeError(f"IMAP credentials missing: {', '.join(missing)}. "
                           f"Update config.json and export {pw_env} with the mailbox password.")

    if bool(CFG.get("imap_ssl", True)):
        M = imaplib.IMAP4_SSL(host, port)
    else:
        M = imaplib.IMAP4(host, port)
    typ, _ = M.login(user, pw)
    if typ != "OK":
        raise RuntimeError("IMAP login failed")
    return M

def _uid_search_new(M, mailbox: str, last_uid: int | None):
    # Select mailbox
    typ, _ = M.select(mailbox, readonly=not bool(CFG.get("imap_mark_seen", False)))
    if typ != "OK":
        raise RuntimeError(f"Cannot select mailbox: {mailbox}")

    # Build UID search query
    # If we have last_uid, search newer UIDs; else SINCE <date>
    if last_uid:
        criterion = f"UID {last_uid+1}:*"
        typ, data = M.uid("SEARCH", None, criterion)
    else:
        since_days = int(CFG.get("imap_since_days", 14))
        since_date = (datetime.utcnow() - timedelta(days=since_days)).strftime("%d-%b-%Y")
        typ, data = M.uid("SEARCH", None, f'(SINCE {since_date})')

    if typ != "OK":
        return []

    # data is [b'1 2 3 ...']
    uids = []
    for block in data:
        if not block:
            continue
        parts = block.decode().strip().split()
        for p in parts:
            if p.isdigit():
                uids.append(int(p))
    return uids

def _save_eml(raw_bytes: bytes, uid: int):
    # Try to parse Date header for filename; fallback to now
    try:
        msg = email.message_from_bytes(raw_bytes)
        hdr_date = msg.get("Date")
    except Exception:
        hdr_date = None

    if hdr_date:
        try:
            # Very tolerant parsing; if it fails we fallback
            from email.utils import parsedate_to_datetime
            dt = parsedate_to_datetime(hdr_date)
            if not dt.tzinfo:
                dt = dt.replace(tzinfo=timezone.utc)
            ts = dt.astimezone(timezone.utc).strftime("%Y%m%d_%H%M%SZ")
        except Exception:
            ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%SZ")
    else:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%SZ")

    os.makedirs(EMAIL_DIR, exist_ok=True)
    fname = f"{ts}_{uid}.eml"
    path = os.path.join(EMAIL_DIR, fname)
    with open(path, "wb") as f:
        f.write(raw_bytes)
    return path

def run_once():
    if not bool(CFG.get("imap_enabled", False)):
        print("[IMAP] disabled in config")
        return 0

    mailbox = CFG.get("imap_mailbox", "INBOX")
    last_uid = (STATE.get("mailboxes") or {}).get(mailbox)
    saved = 0

    M = _imap_login()
    try:
        uids = _uid_search_new(M, mailbox, last_uid)
        if not uids:
            print("[IMAP] no new messages")
            return 0

        # apply batch limit
        uids = sorted(uids)[: int(CFG.get("imap_batch_limit", 200))]

        mark_seen = bool(CFG.get("imap_mark_seen", False))
        fetch_item = "RFC822" if mark_seen else "BODY.PEEK[]"

        for uid in uids:
            typ, data = M.uid("FETCH", str(uid), f"({fetch_item})")
            if typ != "OK" or not data:
                continue
            # data can be [(b'UID ...', bytes), b')']
            raw = None
            for part in data:
                if isinstance(part, tuple) and len(part) >= 2 and isinstance(part[1], (bytes, bytearray)):
                    raw = part[1]
                    break
            if not raw:
                continue
            path = _save_eml(raw, uid)
            saved += 1
            # update state eagerly
            STATE.setdefault("mailboxes", {})[mailbox] = uid
            save_state(STATE)
            log_jsonl({"timestamp": now_iso(), "event": "saved_eml", "mailbox": mailbox, "uid": uid, "path": path})

        print(f"[IMAP] saved {saved} message(s) from {mailbox}")
        return saved
    finally:
        try:
            M.logout()
        except Exception:
            pass

def main():
    print("[*] IMAP fetcher starting (one-shot)...")
    try:
        n = run_once()
        print(f"[*] Done. New emails: {n}")
    except Exception as e:
        log_jsonl({"timestamp": now_iso(), "event": "error", "error": str(e)})
        raise

if __name__ == "__main__":
    main()
