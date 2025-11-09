# modules/persistence_monitor.py
import os, json, time, re
from datetime import datetime, timezone

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CONFIG_FILE = os.path.join(ROOT_DIR, "config.json")
LOG_FILE = os.path.join(ROOT_DIR, "logs", "persistence_monitor.jsonl")
STATE_FILE = os.path.join(ROOT_DIR, "logs", "persistence_state.json")

def now_iso():
    return datetime.now(timezone.utc).isoformat() + "Z"

def load_cfg():
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except FileNotFoundError:
        cfg = {}
    cfg.setdefault("persistence_scan_interval_sec", 30)
    cfg.setdefault("persistence_monitor_verbose", False)
    return cfg

CFG = load_cfg()
VERBOSE = bool(CFG.get("persistence_monitor_verbose", False))

def log_jsonl(obj):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")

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

def read_text(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            return f.read()
    except Exception:
        return ""

def list_systemd_units():
    out = {}
    paths = [
        "/etc/systemd/system",
        os.path.expanduser("~/.config/systemd/user"),
        "/usr/lib/systemd/system",
        "/lib/systemd/system"
    ]
    for base in paths:
        if not os.path.isdir(base):
            continue
        for name in os.listdir(base):
            if not name.endswith(".service"):
                continue
            p = os.path.join(base, name)
            txt = read_text(p)
            execs = re.findall(r"^\s*ExecStart\s*=\s*(.+)$", txt, flags=re.MULTILINE)
            out[p] = {"type": "systemd_service", "exec": execs}
    return out

def list_autostart():
    out = {}
    base = os.path.expanduser("~/.config/autostart")
    if os.path.isdir(base):
        for name in os.listdir(base):
            if not name.endswith(".desktop"):
                continue
            p = os.path.join(base, name)
            txt = read_text(p)
            m = re.search(r"^\s*Exec\s*=\s*(.+)$", txt, flags=re.MULTILINE)
            out[p] = {"type": "autostart_desktop", "exec": m.group(1) if m else None}
    return out

def list_cron():
    out = {}
    if os.path.isfile("/etc/crontab"):
        out["/etc/crontab"] = {"type": "crontab_file", "content": read_text("/etc/crontab")}
    d = "/etc/cron.d"
    if os.path.isdir(d):
        for n in os.listdir(d):
            p = os.path.join(d, n)
            if os.path.isfile(p):
                out[p] = {"type": "cron_d", "content": read_text(p)}
    # current user's crontab
    try:
        from subprocess import run, PIPE
        r = run(["crontab", "-l"], stdout=PIPE, stderr=PIPE, text=True)
        if r.returncode == 0 and r.stdout:
            out["crontab:user"] = {"type": "crontab_user", "content": r.stdout}
    except Exception:
        pass
    return out

def list_misc():
    out = {}
    if os.path.isfile("/etc/rc.local"):
        out["/etc/rc.local"] = {"type": "rc_local", "content": read_text("/etc/rc.local")}
    if os.path.isfile("/etc/ld.so.preload"):
        out["/etc/ld.so.preload"] = {"type": "ld_preload", "content": read_text("/etc/ld.so.preload")}
    return out

def snapshot():
    snap = {}
    snap.update(list_systemd_units())
    snap.update(list_autostart())
    snap.update(list_cron())      # <-- fixed: removed extra ')'
    snap.update(list_misc())
    return snap

def diff_and_log(old: dict, new: dict):
    old_keys = set(old.keys()); new_keys = set(new.keys())
    added = new_keys - old_keys
    removed = old_keys - new_keys
    changed = {k for k in (old_keys & new_keys) if old.get(k) != new.get(k)}

    for k in sorted(added):
        evt = {"timestamp": now_iso(), "event": "persistence_added", "path": k, "details": new[k]}
        if VERBOSE: print(f"[PERSIST][added] {k} -> {new[k].get('type')}")
        log_jsonl(evt)
    for k in sorted(removed):
        evt = {"timestamp": now_iso(), "event": "persistence_removed", "path": k, "details": old[k]}
        if VERBOSE: print(f"[PERSIST][removed] {k}")
        log_jsonl(evt)
    for k in sorted(changed):
        evt = {"timestamp": now_iso(), "event": "persistence_changed", "path": k, "old": old[k], "new": new[k]}
        if VERBOSE: print(f"[PERSIST][changed] {k}")
        log_jsonl(evt)

def main():
    print("[*] Persistence monitor starting (log-only)...")
    state = load_state()
    while True:
        try:
            cur = snapshot()
            prev = state.get("snapshot") or {}
            diff_and_log(prev, cur)
            state["snapshot"] = cur
            save_state(state)
            time.sleep(int(CFG.get("persistence_scan_interval_sec", 30)))
        except KeyboardInterrupt:
            print("[*] Persistence monitor stopped.")
            break
        except Exception as e:
            log_jsonl({"timestamp": now_iso(), "event": "persistence_error", "error": str(e)})
            time.sleep(5)

if __name__ == "__main__":
    main()
