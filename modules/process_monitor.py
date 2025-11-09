# modules/process_monitor.py
import psutil
import hashlib
import json
import time
import os
from datetime import datetime, timezone

# robust import so running as script works
try:
    from modules.proc_ml import score_process
except Exception:
    import sys
    sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
    from modules.proc_ml import score_process

# Load configuration
CONFIG_FILE = os.path.join(os.path.dirname(__file__), "..", "config.json")
try:
    with open(CONFIG_FILE, "r") as f:
        config = json.load(f)
except FileNotFoundError:
    config = {"monitor_interval": 60, "ioc_file": "datasets/malware_hashes.json", "log_dir": "logs"}

MONITOR_INTERVAL = int(config.get("monitor_interval", 60))
IOC_FILE = os.path.join(os.path.dirname(__file__), "..", config.get("ioc_file", "datasets/malware_hashes.json"))
LOG_FILE = os.path.join(os.path.dirname(__file__), "..", config.get("log_dir", "logs"), "process_monitor.jsonl")
SUSPICIOUS_NAMES = ["unknown", "suspicious.exe", "malware"]  # Basic anomaly list

# ML knobs
PROC_ML_ENABLED  = bool(config.get("process_ml_enabled", True))
PROC_ML_MODEL    = os.path.join(os.path.dirname(__file__), "..", config.get("process_ml_model", "models/proc_lr.json"))
PROC_ML_THRESH   = float(config.get("process_ml_threshold", 0.70))
PROC_VERBOSE     = bool(config.get("process_monitor_verbose", False))

# Load threat intel hashes (SHA256)
def load_iocs():
    if os.path.exists(IOC_FILE):
        try:
            with open(IOC_FILE, "r") as f:
                data = json.load(f)
                return set(data) if isinstance(data, list) else set()
        except Exception:
            return set()
    return set()

# Compute SHA256 of a file
def sha256sum(file_path):
    try:
        with open(file_path, "rb") as f:
            h = hashlib.sha256()
            for chunk in iter(lambda: f.read(4096), b""):
                h.update(chunk)
            return h.hexdigest()
    except Exception:
        return None

# Log results to JSONL
def log_result(entry):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")

# Check if hash or name is malicious
def check_ioc(exe_hash, proc_name, iocs):
    if exe_hash and exe_hash in iocs:
        return "MALICIOUS (Hash)"
    if proc_name and proc_name.lower() in [s.lower() for s in SUSPICIOUS_NAMES]:
        return "MALICIOUS (Name)"
    return "OK/Unknown"

def proc_age_seconds(p: psutil.Process) -> float|None:
    try:
        start = p.create_time()
        return max(0.0, time.time() - start)
    except Exception:
        return None

# Monitor processes
def monitor_processes(iocs):
    # cache connections by PID for cheap "has_net" & open ports count
    conns = psutil.net_connections(kind='inet')
    pid_to_ports = {}
    for c in conns:
        try:
            pid = c.pid
        except Exception:
            pid = None
        if pid is None: 
            continue
        r = getattr(c, "raddr", None)
        if r:
            try:
                port = r.port if hasattr(r,"port") else (r[1] if isinstance(r, tuple) and len(r)>1 else None)
            except Exception:
                port = None
        else:
            port = None
        pid_to_ports.setdefault(pid, set())
        if port:
            pid_to_ports[pid].add(port)

    for proc in psutil.process_iter(["pid", "name", "exe", "username", "cpu_percent", "memory_percent", "cmdline", "cwd", "ppid"]):
        try:
            exe_path = proc.info.get("exe")
            exe_hash = sha256sum(exe_path) if exe_path else None
            status = check_ioc(exe_hash, proc.info.get("name", ""), iocs)

            # parent name
            parent_name = None
            try:
                if proc.info.get("ppid"):
                    parent = psutil.Process(proc.info["ppid"])
                    parent_name = parent.name()
            except Exception:
                pass

            # ML scoring if not already malicious via IOC
            ml_block = None
            if PROC_ML_ENABLED and status == "OK/Unknown":
                name = proc.info.get("name")
                cmdline = proc.info.get("cmdline") or []
                cpu = float(proc.info.get("cpu_percent") or 0.0)
                mem = float(proc.info.get("memory_percent") or 0.0)
                is_root = (proc.info.get("username") in {"root", "SYSTEM"}) if proc.info.get("username") else False
                ports = pid_to_ports.get(proc.info.get("pid"), set())
                has_net = bool(ports)
                cwd = proc.info.get("cwd")
                age = proc_age_seconds(proc)

                prob, label, feats, contribs = score_process(
                    name, exe_path, cmdline, parent_name, cpu, mem,
                    is_root, has_net, len(ports), cwd, age,
                    model_path=PROC_ML_MODEL, threshold=PROC_ML_THRESH
                )
                ml_block = {"score": round(prob,4), "label": label, "threshold": PROC_ML_THRESH, "top_contributors": contribs}
                if label == "Likely Suspicious Process":
                    status = "LIKELY_SUSPICIOUS (ML)"

            entry = {
                "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
                "pid": proc.info.get("pid"),
                "name": proc.info.get("name", "N/A"),
                "user": proc.info.get("username", "N/A"),
                "exe": exe_path,
                "cpu_percent": proc.info.get("cpu_percent", 0.0),
                "memory_percent": proc.info.get("memory_percent", 0.0),
                "cmdline": proc.info.get("cmdline") or [],
                "cwd": proc.info.get("cwd"),
                "parent": parent_name,
                "hash": exe_hash,
                "open_files": [f.path for f in proc.open_files()] if proc.open_files() else [],
                "open_ports": sorted(list(pid_to_ports.get(proc.info.get("pid"), set()))),
                "status": status,
            }
            if ml_block:
                entry["ml"] = ml_block

            if PROC_VERBOSE or status != "OK/Unknown":
                print(f"[PROC][{entry['status']}] PID={entry['pid']} NAME={entry['name']}")
                if ml_block:
                    print(f"  ML={ml_block['score']} ({ml_block['label']})  top={', '.join([t['feature'] for t in ml_block['top_contributors'][:3]])}")
                print(f"  EXE: {entry['exe'] or 'N/A'} | HASH: {entry['hash'] or 'N/A'}")
                print(f"  CMD: {' '.join(entry['cmdline'])[:160]}")
                print(f"  PORTS: {entry['open_ports']}")
                print("---")

            log_result(entry)

        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

# Main loop
def run_monitor():
    print("[*] Starting Process Monitor...")
    iocs = load_iocs()
    while True:
        monitor_processes(iocs)
        time.sleep(MONITOR_INTERVAL)

if __name__ == "__main__":
    run_monitor()
