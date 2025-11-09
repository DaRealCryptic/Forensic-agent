import os
import json
import time
import psutil
import platform
from datetime import datetime, timezone

# Load configuration
CONFIG_FILE = os.path.join(os.path.dirname(__file__), "..", "config.json")
try:
    with open(CONFIG_FILE, "r") as f:
        config = json.load(f)
except FileNotFoundError:
    config = {"monitor_interval": 60, "log_dir": "logs"}
LOG_FILE = os.path.join(os.path.dirname(__file__), "..", config.get("log_dir", "logs"), "system_info.jsonl")

# In-memory store for last scanned system info
last_scanned = {}

# Scan system information
def scan_system():
    global last_scanned
    try:
        # OS and platform details
        os_info = {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
        }
        # CPU usage
        cpu_percent = psutil.cpu_percent(interval=1, percpu=False)
        cpu_count = psutil.cpu_count(logical=False)
        # Memory usage
        mem = psutil.virtual_memory()
        # Disk usage (all partitions)
        disk_partitions = {}
        for part in psutil.disk_partitions(all=True):
            if os.path.exists(part.mountpoint):
                try:
                    usage = psutil.disk_usage(part.mountpoint)
                    disk_partitions[part.mountpoint] = {
                        "total_gb": usage.total / (1024 * 1024 * 1024),
                        "used_gb": usage.used / (1024 * 1024 * 1024),
                        "percent": usage.percent
                    }
                except (psutil.Error, PermissionError):
                    continue  # Skip if unreadable
        # Network interfaces
        net_io = psutil.net_io_counters(pernic=True)
        net_interfaces = {iface: {
            "bytes_sent_mb": counters.bytes_sent / (1024 * 1024),
            "bytes_recv_mb": counters.bytes_recv / (1024 * 1024)
        } for iface, counters in net_io.items() if counters.bytes_sent > 0 or counters.bytes_recv > 0}
        # Uptime
        uptime_seconds = psutil.boot_time()
        current_time = datetime.now(timezone.utc).timestamp()
        uptime = current_time - uptime_seconds
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
            "os_info": os_info,
            "cpu_percent": cpu_percent,
            "cpu_cores": cpu_count,
            "memory_total_mb": mem.total / (1024 * 1024),
            "memory_used_mb": mem.used / (1024 * 1024),
            "memory_percent": mem.percent,
            "disk_partitions": disk_partitions,
            "net_interfaces": net_interfaces,
            "uptime_seconds": uptime,
        }
        # Check for significant changes (1% threshold for percentages, 1MB for network, 60s for uptime)
        changed = False
        if not last_scanned:
            changed = True
        else:
            if abs(entry["cpu_percent"] - last_scanned.get("cpu_percent", 0)) > 1.0:
                changed = True
            if abs(entry["memory_percent"] - last_scanned.get("memory_percent", 0)) > 1.0:
                changed = True
            for mount, curr_disk in entry["disk_partitions"].items():
                last_disk = last_scanned.get("disk_partitions", {}).get(mount, {})
                if abs(curr_disk["percent"] - last_disk.get("percent", 0)) > 1.0:
                    changed = True
                    break
            for iface, curr_net in entry["net_interfaces"].items():
                last_net = last_scanned.get("net_interfaces", {}).get(iface, {})
                if abs(curr_net["bytes_sent_mb"] - last_net.get("bytes_sent_mb", 0)) > 1.0 or \
                   abs(curr_net["bytes_recv_mb"] - last_net.get("bytes_recv_mb", 0)) > 1.0:
                    changed = True
                    break
            if abs(entry["uptime_seconds"] - last_scanned.get("uptime_seconds", 0)) > 60.0:
                changed = True
        if changed:
            print(f"[SYS] CPU: {cpu_percent}% | Memory: {mem.percent}% | Disk: {list(disk_partitions.keys())[0]}: {list(disk_partitions.values())[0]['percent']}% | Uptime: {uptime:.0f}s")
            log_result(entry)
            last_scanned = entry.copy()
    except (psutil.AccessDenied, psutil.Error) as e:
        print(f"[ERROR] Cannot scan system: {e}")
        log_result({"timestamp": datetime.now(timezone.utc).isoformat() + "Z", "status": "ERROR", "error": str(e)})

# Log results to JSONL
def log_result(entry):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")

def run_scanner():
    print("[*] Starting System Info Scanner...")
    while True:
        scan_system()
        time.sleep(config.get("monitor_interval", 60))

if __name__ == "__main__":
    run_scanner()
