import os
import json
import time
from datetime import datetime, timezone

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
# Load configuration
CONFIG_FILE = os.path.join(ROOT_DIR, "config.json")
try:
    with open(CONFIG_FILE, "r") as f:
        config = json.load(f)
except FileNotFoundError:
    config = {"scan_locations": [], "monitor_interval": 60, "log_dir": "logs", "max_size_mb": 100}

def default_scan_locations():
    home = os.path.expanduser("~")
    candidates = [
        os.path.join(home, "Downloads"),
        os.path.join(home, "Documents"),
        os.path.join(home, "Desktop"),
        "/tmp"
    ]
    # Preserve order, drop duplicates
    seen = set()
    ordered = []
    for path in candidates:
        if path not in seen:
            ordered.append(path)
            seen.add(path)
    return ordered

def resolve_scan_locations(raw_locations):
    locations = raw_locations or default_scan_locations()
    resolved = []
    for loc in locations:
        expanded = os.path.expanduser(loc)
        if not os.path.isabs(expanded):
            expanded = os.path.abspath(os.path.join(ROOT_DIR, expanded))
        if expanded not in resolved:
            resolved.append(expanded)
    return resolved

SCAN_LOCATIONS = resolve_scan_locations(config.get("scan_locations", []))
LOG_FILE = os.path.join(ROOT_DIR, config.get("log_dir", "logs"), "vuln_scanner.jsonl")
MAX_SIZE_MB = config.get("max_size_mb", 100)  # Configurable max file size in MB

# Check for vulnerabilities
def check_vulnerabilities(file_path, stat_info):
    """Identify various vulnerabilities."""
    mode = stat_info.st_mode
    vulnerabilities = []
    if mode & 0o4000:  # SUID bit
        vulnerabilities.append("SUID")
    if mode & 0o2000:  # SGID bit
        vulnerabilities.append("SGID")
    if mode & 0o1000:  # Sticky bit
        vulnerabilities.append("Sticky Bit")
    if mode & 0o0002:  # World-writable
        vulnerabilities.append("World-Writable")
    if mode & 0o0100 and mode & 0o0001:  # Executable and world-executable
        vulnerabilities.append("World-Executable")
    size_mb = stat_info.st_size / (1024 * 1024)
    if size_mb > MAX_SIZE_MB:
        vulnerabilities.append(f"Large File (> {MAX_SIZE_MB}MB, {size_mb:.2f}MB)")
    if os.path.islink(file_path):
        real_path = os.path.realpath(file_path)
        print(f"DEBUG: Checking symlink - file_path: {file_path}, real_path: {real_path}")
        is_external = True
        for scan_loc in SCAN_LOCATIONS:
            if real_path.startswith(scan_loc):
                is_external = False
                break
        if is_external:
            vulnerabilities.append("External Symlink")
    return vulnerabilities if vulnerabilities else None

# Scan locations for vulnerabilities
def scan_locations():
    for directory in SCAN_LOCATIONS:
        if not os.path.exists(directory):
            print(f"[ERROR] Directory {directory} does not exist. Skipping.")
            log_result({"timestamp": datetime.now(timezone.utc).isoformat() + "Z", "file_path": directory, "status": "ERROR", "error": "Directory not found"})
            continue
        for root, _, files in os.walk(directory):
            for file in files:
                file_path = os.path.join(root, file)
                try:
                    stat_info = os.stat(file_path)
                    vulnerabilities = check_vulnerabilities(file_path, stat_info)
                    if vulnerabilities:
                        entry = {
                            "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
                            "file_path": file_path,
                            "owner": stat_info.st_uid,  # Numeric UID
                            "permissions": oct(stat_info.st_mode)[-4:],  # Full octal mode
                            "vulnerabilities": vulnerabilities,
                        }
                        print(f"[VULN] {file_path} | Vulnerabilities: {', '.join(vulnerabilities)} | Permissions: {entry['permissions']}")
                        log_result(entry)
                except (PermissionError, FileNotFoundError) as e:
                    print(f"[ERROR] Cannot scan {file_path}: {e}")
                    log_result({"timestamp": datetime.now(timezone.utc).isoformat() + "Z", "file_path": file_path, "status": "ERROR", "error": str(e)})

# Log results to JSONL
def log_result(entry):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")

def run_scanner():
    print("[*] Starting Vulnerability Scanner...")
    while True:
        scan_locations()
        time.sleep(config.get("monitor_interval", 60))

if __name__ == "__main__":
    run_scanner()
