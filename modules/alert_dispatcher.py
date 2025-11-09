# modules/alert_dispatcher.py
import os
import sys
import json
import time
import hashlib
import socket
import argparse
from datetime import datetime, timezone
from logging.handlers import SysLogHandler

# --------------- Paths & config ---------------
ROOT_DIR   = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CONFIG_FN  = os.path.join(ROOT_DIR, "config.json")
LOG_DIR    = os.path.join(ROOT_DIR, "logs")
INCIDENTS  = os.path.join(LOG_DIR, "threat_analyzer.jsonl")
ALERTS_OUT = os.path.join(LOG_DIR, "alerts.jsonl")
STATE_FN   = os.path.join(LOG_DIR, "alert_dispatcher_state.json")

try:
    import requests  # optional (webhook)
    REQUESTS_OK = True
except Exception:
    REQUESTS_OK = False

def load_config():
    try:
        with open(CONFIG_FN, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except FileNotFoundError:
        cfg = {}

    # Defaults
    ad = cfg.setdefault("alert_dispatcher", {})
    ad.setdefault("enabled", True)
    ad.setdefault("watch", True)                    # tail -f mode
    ad.setdefault("poll_interval_sec", 2)
    ad.setdefault("cooldown_seconds", 900)          # 15 minutes
    ad.setdefault("min_severity", "medium")         # low|medium|high|critical

    # score thresholds
    ad.setdefault("critical_threshold", 85)
    ad.setdefault("high_threshold", 70)
    ad.setdefault("medium_threshold", 55)
    ad.setdefault("low_threshold", 40)

    # Destinations
    dest = ad.setdefault("destinations", {})
    dest.setdefault("stdout", True)
    dest.setdefault("syslog", False)
    dest.setdefault("webhook", False)

    # Syslog config
    syscfg = ad.setdefault("syslog_config", {})
    syscfg.setdefault("address", "/dev/log")        # or "127.0.0.1"
    syscfg.setdefault("port", 514)                  # used only if address is IP/host
    syscfg.setdefault("facility", "user")           # user | daemon | local0..local7
    syscfg.setdefault("tag", "forensic-agent")

    # Webhook config (generic JSON POST)
    wh = ad.setdefault("webhook_config", {})
    wh.setdefault("url", "")
    wh.setdefault("headers", {"Content-Type": "application/json"})
    wh.setdefault("verify_tls", True)
    wh.setdefault("timeout_sec", 5)

    return cfg

CFG  = load_config()
ACFG = CFG["alert_dispatcher"]

# --------------- Severity & scoring ---------------
SEV_ORDER = ["low", "medium", "high", "critical"]
SEV_RANK  = {s:i for i,s in enumerate(SEV_ORDER)}

def severity_for_score(score: int) -> str:
    if score >= int(ACFG["critical_threshold"]): return "critical"
    if score >= int(ACFG["high_threshold"]):     return "high"
    if score >= int(ACFG["medium_threshold"]):   return "medium"
    if score >= int(ACFG["low_threshold"]):      return "low"
    return "low"

def meets_min_severity(sev: str, min_sev: str) -> bool:
    return SEV_RANK.get(sev, 0) >= SEV_RANK.get(min_sev, 0)

# --------------- State (offsets & cooldowns) ---------------
def load_state():
    try:
        with open(STATE_FN, "r", encoding="utf-8") as f:
            st = json.load(f)
            if isinstance(st, dict):
                st.setdefault("offsets", {})   # path -> {"pos": int, "inode": int}
                st.setdefault("last_sent", {}) # fp -> epoch seconds
                return st
    except Exception:
        pass
    return {"offsets": {}, "last_sent": {}}

def save_state(st):
    os.makedirs(os.path.dirname(STATE_FN), exist_ok=True)
    try:
        with open(STATE_FN, "w", encoding="utf-8") as f:
            json.dump(st, f, ensure_ascii=False, separators=(",", ":"))
    except Exception:
        pass

STATE = load_state()

# --------------- Utils ---------------
def now_iso():
    return datetime.now(timezone.utc).isoformat() + "Z"

def sha1_of(obj) -> str:
    h = hashlib.sha1()
    h.update(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8", errors="ignore"))
    return h.hexdigest()

def file_inode(path):
    try:
        return os.stat(path).st_ino
    except Exception:
        return None

def open_incidents_file():
    # Handle missing file gracefully; create empty one if needed
    if not os.path.exists(INCIDENTS):
        os.makedirs(os.path.dirname(INCIDENTS), exist_ok=True)
        open(INCIDENTS, "a").close()
    return open(INCIDENTS, "r", encoding="utf-8", errors="ignore")

def read_new_lines(f, path):
    """Yield new JSON objects since last offset; maintain inode/offset in STATE."""
    st_off = STATE["offsets"].get(path, {"pos": 0, "inode": None})
    cur_inode = file_inode(path)
    if st_off["inode"] is None or st_off["inode"] != cur_inode:
        # file rotated/truncated; reset
        st_off = {"pos": 0, "inode": cur_inode}
    f.seek(0, os.SEEK_END)
    end_pos = f.tell()
    # if saved pos > end, reset (truncation)
    if st_off["pos"] > end_pos:
        st_off["pos"] = 0
    f.seek(st_off["pos"], os.SEEK_SET)

    while True:
        line = f.readline()
        if not line:
            break
        st_off["pos"] = f.tell()
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            yield obj
        except Exception:
            continue

    STATE["offsets"][path] = st_off

def compact_summary(inc: dict) -> str:
    kind = inc.get("kind") or "INCIDENT"
    score = inc.get("score")
    ent = inc.get("entities") or {}
    ip = ent.get("ip") or ent.get("raddr_ip")
    exe = ent.get("exe")
    pid = ent.get("pid")
    dom = ent.get("domain")
    subject = ent.get("email_subject")
    focus = ip or dom or (exe and f"{exe} pid={pid}") or subject or ""
    return f"{kind} (score={score}) {focus}".strip()

def fingerprint(inc: dict) -> str:
    """Stable-ish fingerprint for dedupe/cooldown."""
    kind = inc.get("kind")
    ioc  = inc.get("ioc") or []
    # prefer the first IOC's type+value
    primary_ioc = None
    if ioc:
        it = (ioc[0].get("type"), ioc[0].get("value"))
        primary_ioc = f"{it[0]}:{it[1]}" if it[0] and it[1] else None
    ent = inc.get("entities") or {}
    pid = ent.get("pid")
    exe = ent.get("exe")
    ip  = ent.get("ip") or ent.get("raddr_ip")
    dom = ent.get("domain")
    base = {"kind": kind, "ioc": primary_ioc, "exe": exe, "pid": pid, "ip": ip, "domain": dom}
    return sha1_of(base)

def write_alert(alert: dict):
    os.makedirs(os.path.dirname(ALERTS_OUT), exist_ok=True)
    with open(ALERTS_OUT, "a", encoding="utf-8") as f:
        f.write(json.dumps(alert, ensure_ascii=False) + "\n")

# --------------- Destinations ---------------
def send_stdout(alert: dict):
    sev = alert["severity"].upper()
    msg = f"[ALERT][{sev}][{alert['score']}] {alert['summary']}"
    print(msg, flush=True)

def build_syslog_handler():
    cfg = ACFG["syslog_config"]
    address = cfg.get("address", "/dev/log")
    facility = cfg.get("facility", "user").lower()
    facility_map = {
        "user": SysLogHandler.LOG_USER, "daemon": SysLogHandler.LOG_DAEMON,
        "local0": SysLogHandler.LOG_LOCAL0, "local1": SysLogHandler.LOG_LOCAL1,
        "local2": SysLogHandler.LOG_LOCAL2, "local3": SysLogHandler.LOG_LOCAL3,
        "local4": SysLogHandler.LOG_LOCAL4, "local5": SysLogHandler.LOG_LOCAL5,
        "local6": SysLogHandler.LOG_LOCAL6, "local7": SysLogHandler.LOG_LOCAL7,
    }
    fac = facility_map.get(facility, SysLogHandler.LOG_USER)
    try:
        if isinstance(address, str) and os.path.exists(address):
            handler = SysLogHandler(address=address, facility=fac)
        else:
            host = address if isinstance(address, str) else "127.0.0.1"
            port = int(cfg.get("port", 514))
            handler = SysLogHandler(address=(host, port), facility=fac)
        return handler, cfg.get("tag", "forensic-agent")
    except Exception:
        return None, "forensic-agent"

SYSLOG_HANDLER, SYSLOG_TAG = (build_syslog_handler() if ACFG["destinations"]["syslog"] else (None, "forensic-agent"))

def send_syslog(alert: dict):
    if not SYSLOG_HANDLER:
        return
    try:
        sev = alert["severity"].upper()
        body = f"{SYSLOG_TAG}: [{sev}][{alert['score']}] {alert['summary']}"
        SYSLOG_HANDLER.emit(type("R", (), {"msg": body, "levelno": 0, "levelname": "INFO"}))
    except Exception:
        pass

def send_webhook(alert: dict):
    if not ACFG["destinations"]["webhook"]:
        return
    if not REQUESTS_OK:
        print("[alert_dispatcher] requests not installed; cannot send webhook", file=sys.stderr)
        return
    wh = ACFG["webhook_config"]
    url = wh.get("url") or ""
    if not url:
        return
    headers = wh.get("headers") or {"Content-Type": "application/json"}
    verify  = bool(wh.get("verify_tls", True))
    timeout = int(wh.get("timeout_sec", 5))
    try:
        requests.post(url, headers=headers, json=alert, timeout=timeout, verify=verify)
    except Exception:
        pass

# --------------- Core ---------------
def dispatch_incident(inc: dict):
    """Apply severity, dedupe/cooldown, route to destinations, log alert."""
    score = int(inc.get("score", 0))
    sev   = severity_for_score(score)
    if not meets_min_severity(sev, ACFG["min_severity"]):
        return False  # below threshold

    fp = fingerprint(inc)
    now = time.time()
    last = STATE["last_sent"].get(fp)
    if last and (now - last) < int(ACFG["cooldown_seconds"]):
        return False  # cooled down (duplicate)

    summary = compact_summary(inc)
    alert = {
        "timestamp": now_iso(),
        "severity": sev,
        "score": score,
        "kind": inc.get("kind"),
        "summary": summary,
        "ioc": (inc.get("ioc") or [])[:3],
        "entities": inc.get("entities") or {},
        "fingerprint": fp
    }
    # Persist first (audit)
    write_alert(alert)

    # Route
    if ACFG["destinations"]["stdout"]:
        send_stdout(alert)
    if ACFG["destinations"]["syslog"]:
        send_syslog(alert)
    if ACFG["destinations"]["webhook"]:
        send_webhook(alert)

    # Update cooldown state
    STATE["last_sent"][fp] = now
    return True

def run_once():
    sent = 0
    with open_incidents_file() as f:
        for obj in read_new_lines(f, INCIDENTS):
            sent += 1 if dispatch_incident(obj) else 0
    save_state(STATE)
    return sent

def watch_loop():
    print("[*] Alert dispatcher watching for incidents...")
    # open once; handle rotation by reopening if inode changes
    last_inode = file_inode(INCIDENTS)
    f = open_incidents_file()
    # seek to current end on first launch (only alert on new incidents)
    STATE["offsets"][INCIDENTS] = {"pos": os.path.getsize(INCIDENTS), "inode": last_inode}
    save_state(STATE)

    try:
        while True:
            cur_inode = file_inode(INCIDENTS)
            if cur_inode != last_inode:
                # rotated/recreated
                f.close()
                f = open_incidents_file()
                last_inode = cur_inode
                STATE["offsets"][INCIDENTS] = {"pos": 0, "inode": last_inode}

            _ = run_once()
            time.sleep(int(ACFG["poll_interval_sec"]))
    finally:
        try:
            f.close()
        except Exception:
            pass

# --------------- CLI ---------------
def main():
    parser = argparse.ArgumentParser(description="Alert dispatcher for forensic-agent incidents")
    parser.add_argument("--once", action="store_true", help="Process new incidents once and exit")
    parser.add_argument("--min-sev", choices=SEV_ORDER, help="Override minimum severity for this run")
    parser.add_argument("--cooldown", type=int, help="Override cooldown seconds for this run")
    args = parser.parse_args()

    if args.min_sev:
        ACFG["min_severity"] = args.min_sev
    if args.cooldown is not None:
        ACFG["cooldown_seconds"] = args.cooldown

    if args.once or not ACFG.get("watch", True):
        sent = run_once()
        print(f"[*] Alerts sent: {sent}")
    else:
        watch_loop()

if __name__ == "__main__":
    main()
