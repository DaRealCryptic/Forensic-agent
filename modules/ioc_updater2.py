import os
import sqlite3
import requests
import json
from datetime import datetime, timezone
from urllib.parse import urlparse
import logging

# === CONFIG ===
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_FILE = os.path.join(BASE_DIR, "datasets", "ioc.db")
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")

# Set up logging
LOG_FILE = os.path.join(BASE_DIR, "logs", "ioc_updater.log")
logging.basicConfig(filename=LOG_FILE, level=logging.DEBUG,
                    format='%(asctime)s - %(levelname)s - %(message)s')

try:
    with open(CONFIG_FILE, "r") as f:
        CONFIG = json.load(f)
except FileNotFoundError:
    CONFIG = {}
    logging.warning("config.json not found, using defaults")

API_KEYS = CONFIG.get("api_keys", {})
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
    cfg_val = (API_KEYS.get(name) or "").strip()
    return cfg_val

URLHAUS_KEY = resolve_api_key("urlhaus")
MALWAREBAZAAR_KEY = resolve_api_key("malwarebazaar")
PHISHTANK_KEY = resolve_api_key("phishtank")  # Add PhishTank API key if needed

# Updated endpoints
FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
PHISHSTATS_URL = "https://phishstats.info/phishing_api.php"  # Updated endpoint
PHISHTANK_URL = "http://data.phishtank.com/data/online-valid.json"  # Basic URL

# Enabled feeds from config
ENABLED_FEEDS = CONFIG.get("ioc_feeds", {})

# === DB SETUP ===
def init_db():
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS urls (
        url TEXT PRIMARY KEY,
        domain TEXT,
        source TEXT,
        first_seen TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS domains (
        domain TEXT PRIMARY KEY,
        source TEXT,
        first_seen TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS ips (
        ip TEXT PRIMARY KEY,
        source TEXT,
        first_seen TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS hashes (
        hash TEXT PRIMARY KEY,
        hash_type TEXT,
        source TEXT,
        first_seen TEXT
    )
    """)

    conn.commit()
    conn.close()

# === HELPERS ===
def now_ts():
    return datetime.now(timezone.utc).isoformat()

def get_domain_from_url(url):
    try:
        return urlparse(url).netloc
    except Exception as e:
        logging.error(f"Failed to parse domain from URL {url}: {e}")
        return None

def insert_ioc(table, values):
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    placeholders = ",".join("?" * len(values))
    query = f"INSERT OR IGNORE INTO {table} VALUES ({placeholders})"
    try:
        cur.execute(query, values)
        conn.commit()
    except sqlite3.Error as e:
        logging.error(f"Database error inserting into {table}: {e}")
    finally:
        conn.close()

# === FETCH & UPDATE ===
def update_feodo():
    if not ENABLED_FEEDS.get("feodo_tracker", True):
        return
    print("[*] Fetching Feodo Tracker feed...")
    logging.info("Fetching Feodo Tracker feed")
    try:
        r = requests.get(FEODO_URL, timeout=60)
        r.raise_for_status()
        data = r.json()
    except Exception as e:
        print(f"[ERROR] Failed to fetch Feodo Tracker data: {e}")
        logging.error(f"Feodo Tracker fetch failed: {e}")
        return

    new_ips = 0
    for item in data:
        ip = item.get("ip_address")
        if not ip:
            continue
        try:
            insert_ioc("ips", (ip, "abuse.ch_feodo", now_ts()))
            new_ips += 1
        except Exception as e:
            logging.error(f"Failed to insert IP {ip}: {e}")

    print(f"[+] Added {new_ips} new IPs from Feodo Tracker")
    logging.info(f"Added {new_ips} IPs from Feodo Tracker")

def update_urlhaus():
    if not ENABLED_FEEDS.get("urlhaus", True):
        return
    if not URLHAUS_KEY:
        print("[!] No URLHaus Auth-Key in config.json, skipping")
        logging.warning("No URLHaus Auth-Key, skipping update")
        return
    print("[*] Fetching URLHaus feed...")
    logging.info("Fetching URLHaus feed")
    try:
        headers = {"Auth-Key": URLHAUS_KEY}
        r = requests.get(URLHAUS_URL, headers=headers, timeout=60)
        r.raise_for_status()
        data = r.json()
    except Exception as e:
        print(f"[ERROR] Failed to fetch URLHaus data: {e}")
        logging.error(f"URLHaus fetch failed: {e}")
        return

    new_urls, new_domains = 0, 0
    for entry in data.get("urls", []):
        url = entry.get("url")
        if not url:
            continue
        domain = get_domain_from_url(url)

        try:
            insert_ioc("urls", (url, domain, "urlhaus", now_ts()))
            new_urls += 1
        except Exception as e:
            logging.error(f"Failed to insert URL {url}: {e}")

        if domain:
            try:
                insert_ioc("domains", (domain, "urlhaus", now_ts()))
                new_domains += 1
            except Exception as e:
                logging.error(f"Failed to insert domain {domain}: {e}")

    print(f"[+] Added {new_urls} new URLs and {new_domains} new domains from URLHaus")
    logging.info(f"Added {new_urls} URLs and {new_domains} domains from URLHaus")

def update_malwarebazaar():
    if not ENABLED_FEEDS.get("malwarebazaar", True):
        return
    if not MALWAREBAZAAR_KEY:
        print("[!] No MalwareBazaar API key in config.json, skipping")
        logging.warning("No MalwareBazaar API key, skipping update")
        return
    print("[*] Fetching MalwareBazaar recent malware samples...")
    logging.info(f"Fetching MalwareBazaar feed with Auth-Key: [REDACTED]")
    try:
        headers = {"Auth-Key": MALWAREBAZAAR_KEY}
        data = {"query": "get_recent", "selector": "time"}  # Changed to 'time' for last 60m
        r = requests.post(MALWAREBAZAAR_URL, data=data, headers=headers, timeout=60)
        if r.status_code == 200:
            response_data = r.json()
            logging.debug(f"MalwareBazaar response: {response_data}")
        else:
            logging.warning(f"60m query failed with {r.status_code}, trying all samples")
            data = {"query": "get_recent", "selector": "all"}  # Fallback to all
            r = requests.post(MALWAREBAZAAR_URL, data=data, headers=headers, timeout=60)
            r.raise_for_status()
            response_data = r.json()
            logging.debug(f"MalwareBazaar response (all): {response_data}")
    except Exception as e:
        print(f"[ERROR] Failed to fetch MalwareBazaar data: {e}")
        logging.error(f"MalwareBazaar fetch failed: {e}")
        return

    new_hashes = 0
    for sample in response_data.get("data", []):
        sha256 = sample.get("sha256_hash") or sample.get("hash")
        if not sha256:
            logging.debug(f"Skipping sample with no hash: {sample}")
            continue
        try:
            insert_ioc("hashes", (sha256, "sha256", "malwarebazaar", now_ts()))
            new_hashes += 1
        except Exception as e:
            logging.error(f"Failed to insert hash {sha256}: {e}")

    print(f"[+] Added {new_hashes} new hashes from MalwareBazaar")
    logging.info(f"Added {new_hashes} hashes from MalwareBazaar")

def update_phishstats():
    if not ENABLED_FEEDS.get("phishstats", True):
        return
    print("[*] Fetching PhishStats feed...")
    logging.info("Fetching PhishStats feed")
    try:
        r = requests.get(PHISHSTATS_URL, timeout=60)
        r.raise_for_status()
        data = r.json()
    except Exception as e:
        print(f"[ERROR] Failed to fetch PhishStats data: {e}")
        logging.error(f"PhishStats fetch failed: {e}")
        try:
            logging.info("Falling back to PhishTank feed")
            r = requests.get(PHISHTANK_URL, timeout=60)
            r.raise_for_status()
            data = r.json()
            for item in data:
                url = item.get("url")
                if not url:
                    continue
                domain = get_domain_from_url(url)
                try:
                    insert_ioc("urls", (url, domain, "phishtank", now_ts()))
                except Exception as e:
                    logging.error(f"Failed to insert URL {url}: {e}")
        except Exception as e:
            print(f"[ERROR] Failed to fetch PhishTank data: {e}")
            logging.error(f"PhishTank fetch failed: {e}")
            return

    new_urls, new_domains = 0, 0
    for entry in data:
        url = entry.get("url")
        if not url:
            continue
        domain = get_domain_from_url(url)

        try:
            insert_ioc("urls", (url, domain, "phishstats", now_ts()))
            new_urls += 1
        except Exception as e:
            logging.error(f"Failed to insert URL {url}: {e}")

        if domain:
            try:
                insert_ioc("domains", (domain, "phishstats", now_ts()))
                new_domains += 1
            except Exception as e:
                logging.error(f"Failed to insert domain {domain}: {e}")

    print(f"[+] Added {new_urls} new URLs and {new_domains} new domains from PhishStats/PhishTank")
    logging.info(f"Added {new_urls} URLs and {new_domains} domains from PhishStats/PhishTank")

# === MAIN ===
if __name__ == "__main__":
    os.makedirs(os.path.join(BASE_DIR, "datasets"), exist_ok=True)
    init_db()
    update_feodo()
    update_urlhaus()
    update_malwarebazaar()
    update_phishstats()
