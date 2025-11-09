# web/api.py
import os, json, sqlite3, pathlib
from collections import deque
from datetime import datetime
from typing import List, Dict, Any, Optional

from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

# Optional basic auth (off by default)
from fastapi.security import HTTPBasic, HTTPBasicCredentials
import secrets

ROOT = pathlib.Path(__file__).resolve().parents[1]
CFG_PATH = ROOT / "config.json"
LOGS = ROOT / "logs"
DATASETS = ROOT / "datasets"
IOC_DB = DATASETS / "ioc.db"
RESPONSE_JSON = ROOT / "response.json"

def load_cfg() -> dict:
    try:
        with open(CFG_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}

CFG = load_cfg()

# ---- optional Basic Auth (configurable) ----
security = HTTPBasic(auto_error=False)
WEB_CFG = CFG.get("web", {}) if isinstance(CFG.get("web", {}), dict) else {}
AUTH_ENABLED = bool(WEB_CFG.get("basic_auth", {}).get("enabled", False))
AUTH_USER = WEB_CFG.get("basic_auth", {}).get("username", "")
AUTH_PASS = WEB_CFG.get("basic_auth", {}).get("password", "")

def require_auth(credentials: HTTPBasicCredentials | None = Depends(security)):
    if not AUTH_ENABLED:
        return True
    if not credentials:
        raise HTTPException(status_code=401, detail="Unauthorized")
    correct_user = secrets.compare_digest(credentials.username or "", AUTH_USER or "")
    correct_pass = secrets.compare_digest(credentials.password or "", AUTH_PASS or "")
    if not (correct_user and correct_pass):
        raise HTTPException(status_code=401, detail="Unauthorized")
    return True

app = FastAPI(title="Forensic Agent UI")

# serve the simple static index
app.mount("/static", StaticFiles(directory=str((ROOT / "web" / "static"))), name="static")

def tail_jsonl(path: pathlib.Path, n: int = 200) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    dq: deque[str] = deque(maxlen=n)
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            dq.append(line.strip())
    out = []
    for line in dq:
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except Exception:
            # return raw if not json
            out.append({"raw": line})
    return out

def file_mtime(path: pathlib.Path) -> Optional[str]:
    try:
        return datetime.utcfromtimestamp(path.stat().st_mtime).isoformat() + "Z"
    except Exception:
        return None

SOURCE_MAP = {
    "network": LOGS / "network_scanner.jsonl",
    "process": LOGS / "process_monitor.jsonl",
    "file": LOGS / "file_scanner.jsonl",
    "email": LOGS / "email_parser.jsonl",
    "persistence": LOGS / "persistence_monitor.jsonl",
    "alert": LOGS / "alert_dispatcher.jsonl",
    "threat": LOGS / "threat_analyzer.jsonl",
    # add more here if needed
}

@app.get("/health")
def health():
    return {"ok": True, "time": datetime.utcnow().isoformat() + "Z"}

@app.get("/api/ioc/stats", dependencies=[Depends(require_auth)])
def ioc_stats():
    counts = {"ips": 0, "domains": 0, "urls": 0, "hashes": 0}
    ok = IOC_DB.exists()
    if ok:
        try:
            conn = sqlite3.connect(str(IOC_DB))
            cur = conn.cursor()
            for tbl in ("ips", "domains", "urls", "hashes"):
                try:
                    cur.execute(f"SELECT COUNT(*) FROM {tbl}")
                    counts[tbl] = int(cur.fetchone()[0])
                except sqlite3.OperationalError:
                    counts[tbl] = 0
        finally:
            conn.close()
    return {"ok": ok, "counts": counts, "db_mtime": file_mtime(IOC_DB)}

@app.get("/api/logs/{source}", dependencies=[Depends(require_auth)])
def get_logs(source: str, tail: int = 200):
    path = SOURCE_MAP.get(source)
    if not path:
        raise HTTPException(status_code=404, detail="Unknown source")
    items = tail_jsonl(path, n=max(1, min(tail, 2000)))
    return {"source": source, "path": str(path), "mtime": file_mtime(path), "items": items}

@app.get("/api/incidents", dependencies=[Depends(require_auth)])
def get_incidents():
    if not RESPONSE_JSON.exists():
        return {"ok": False, "items": []}
    try:
        with open(RESPONSE_JSON, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        data = []
    return {"ok": True, "items": data}

# simple overview aggregates
@app.get("/api/overview", dependencies=[Depends(require_auth)])
def overview():
    # what logs exist + latest timestamp from each
    sources = {}
    for name, path in SOURCE_MAP.items():
        sources[name] = {
            "exists": path.exists(),
            "mtime": file_mtime(path),
            "size_bytes": path.stat().st_size if path.exists() else 0
        }
    return {
        "ioc_db": {"exists": IOC_DB.exists(), "mtime": file_mtime(IOC_DB)},
        "sources": sources
    }

# ----------- simple UI page -----------
INDEX_HTML = (ROOT / "web" / "index.html")
@app.get("/", response_class=HTMLResponse)
def index():
    if INDEX_HTML.exists():
        return INDEX_HTML.read_text(encoding="utf-8")
    # fallback minimal page
    return HTMLResponse("<h1>Forensic Agent UI</h1><p>Place web/index.html to customize.</p>")
