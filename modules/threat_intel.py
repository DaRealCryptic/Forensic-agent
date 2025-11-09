# modules/threat_intel.py
import os, json, sqlite3, argparse, ipaddress
from datetime import datetime, timezone, timedelta
from collections import defaultdict

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CONFIG_FILE = os.path.join(ROOT_DIR, "config.json")

def load_config():
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    except FileNotFoundError:
        cfg = {}
    # defaults
    cfg.setdefault("log_dir", "logs")
    cfg.setdefault("threat_intel_verbose", False)
    cfg.setdefault("threat_intel_time_window_hours", 48)
    cfg.setdefault("threat_intel_min_score", 50)
    cfg.setdefault("threat_intel_write_response_json", True)
    cfg.setdefault("threat_intel_response_file", "response.json")
    return cfg

CFG = load_config()
LOG_DIR = os.path.join(ROOT_DIR, CFG.get("log_dir", "logs"))

# input logs (JSONL)
LOG_EMAIL   = os.path.join(LOG_DIR, "email_parser.jsonl")
LOG_NET     = os.path.join(LOG_DIR, "network_scanner.jsonl")
LOG_PROC    = os.path.join(LOG_DIR, "process_monitor.jsonl")
LOG_FILES   = os.path.join(LOG_DIR, "file_scanner.jsonl")

# output
LOG_OUT     = os.path.join(LOG_DIR, "threat_analyzer.jsonl")
RESPONSE_FN = os.path.join(ROOT_DIR, CFG.get("threat_intel_response_file", "response.json"))

IOC_DB      = os.path.join(ROOT_DIR, "datasets", "ioc.db")
VERBOSE     = bool(CFG.get("threat_intel_verbose", False))
WIN_HOURS   = int(CFG.get("threat_intel_time_window_hours", 48))
MIN_SCORE   = int(CFG.get("threat_intel_min_score", 50))
WRITE_RESP  = bool(CFG.get("threat_intel_write_response_json", True))

# ---------------- utils ----------------
def now_iso():
    return datetime.now(timezone.utc).isoformat() + "Z"

def parse_ts(s: str | None) -> datetime | None:
    if not s:
        return None
    t = s.strip()
    # tolerate "+00:00Z" or trailing "Z"
    if t.endswith("Z") and "+" in t:
        t = t[:-1]
    if t.endswith("Z"):
        t = t[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(t)
    except Exception:
        return None

def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return not (addr.is_private or addr.is_loopback or addr.is_link_local)
    except Exception:
        return False

def log_jsonl(entry: dict):
    os.makedirs(os.path.dirname(LOG_OUT), exist_ok=True)
    with open(LOG_OUT, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")

def read_jsonl(path: str):
    if not os.path.exists(path):
        return []
    out = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except Exception:
                continue
    return out

def domain_suffix_hit(hostname: str, domains: set[str]) -> bool:
    if not hostname:
        return False
    hn = hostname.lower().strip(".")
    if hn in domains:
        return True
    parts = hn.split(".")
    for i in range(1, len(parts)):
        if ".".join(parts[i:]) in domains:
            return True
    return False

# ---------------- IOC store ----------------
class IOCStore:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.ips = set(); self.domains = set(); self.urls = set(); self.hashes = set()
        self.ctx_ip = {}; self.ctx_dom = {}; self.ctx_url = {}; self.ctx_hash = {}
        self.load()

    def load(self):
        if not os.path.exists(self.db_path):
            return
        conn = sqlite3.connect(self.db_path)
        try:
            cur = conn.cursor()
            # ips
            try:
                for row in cur.execute("SELECT ip,source,first_seen,last_seen FROM ips"):
                    ip, src, fs, ls = row
                    if ip: 
                        self.ips.add(ip)
                        self.ctx_ip[ip] = {"source": src, "first_seen": fs, "last_seen": ls}
            except sqlite3.OperationalError:
                pass
            # domains
            try:
                for row in cur.execute("SELECT domain,source,first_seen,last_seen FROM domains"):
                    d, src, fs, ls = row
                    if d:
                        dn = d.lower().strip(".")
                        self.domains.add(dn)
                        self.ctx_dom[dn] = {"source": src, "first_seen": fs, "last_seen": ls}
            except sqlite3.OperationalError:
                pass
            # urls
            try:
                for row in cur.execute("SELECT url,source,first_seen,last_seen FROM urls"):
                    u, src, fs, ls = row
                    if u:
                        self.urls.add(u)
                        self.ctx_url[u] = {"source": src, "first_seen": fs, "last_seen": ls}
            except sqlite3.OperationalError:
                pass
            # hashes
            try:
                for row in cur.execute("SELECT hash,source,hash_type,first_seen,last_seen FROM hashes"):
                    h, src, htype, fs, ls = row
                    if h:
                        self.hashes.add(h)
                        self.ctx_hash[h] = {"source": src, "hash_type": htype, "first_seen": fs, "last_seen": ls}
            except sqlite3.OperationalError:
                pass
        finally:
            conn.close()

IOC = IOCStore(IOC_DB)

# ---------------- correlation core ----------------
def within_window(ts: datetime, floor: datetime, ceil: datetime) -> bool:
    return ts is not None and floor <= ts <= ceil

def score_incident(base: int, factors: list[int]) -> int:
    s = base + sum(factors)
    return max(0, min(100, s))

def correlate(hours: int = WIN_HOURS, min_score: int = MIN_SCORE):
    # window
    now = datetime.now(timezone.utc)
    floor = now - timedelta(hours=hours)

    # load logs & filter window
    emails = [e for e in read_jsonl(LOG_EMAIL) if within_window(parse_ts(e.get("timestamp")), floor, now)]
    nets   = [e for e in read_jsonl(LOG_NET)   if within_window(parse_ts(e.get("timestamp")), floor, now)]
    procs  = [e for e in read_jsonl(LOG_PROC)  if within_window(parse_ts(e.get("timestamp")), floor, now)]
    files  = [e for e in read_jsonl(LOG_FILES) if within_window(parse_ts(e.get("timestamp")), floor, now)]

    # build indices
    idx_email_by_domain = defaultdict(list)
    idx_email_by_url = defaultdict(list)
    for e in emails:
        for u in e.get("urls", []) or []:
            idx_email_by_url[u].append(e)
            # domain
            try:
                from urllib.parse import urlparse
                host = urlparse(u).netloc.lower()
            except Exception:
                host = None
            if host:
                idx_email_by_domain[host].append(e)

    idx_net_by_ip = defaultdict(list)
    idx_net_by_domain = defaultdict(list)
    for n in nets:
        ip = n.get("raddr_ip")
        if ip:
            idx_net_by_ip[ip].append(n)
        rdns = (n.get("rdns") or "").lower().strip(".") if n.get("rdns") else None
        if rdns:
            idx_net_by_domain[rdns].append(n)

    idx_proc_by_hash = defaultdict(list)
    idx_proc_by_pid  = defaultdict(list)
    for p in procs:
        if p.get("hash"):
            idx_proc_by_hash[p["hash"]].append(p)
        if p.get("pid") is not None:
            idx_proc_by_pid[p["pid"]].append(p)

    idx_file_by_hash = defaultdict(list)
    for f in files:
        h = f.get("sha256") or f.get("hash")
        if h:
            idx_file_by_hash[h].append(f)

    # build incidents
    incidents = []

    # 1) C2 / IOC IP connections
    for n in nets:
        ip = n.get("raddr_ip")
        if not ip or not is_public_ip(ip):
            continue
        if ip in IOC.ips:
            base = 70
            factors = []
            evid = [("network", n)]
            # check related process details
            pid = n.get("pid")
            if pid in idx_proc_by_pid:
                evid += [("process", pe) for pe in idx_proc_by_pid[pid][:3]]
                factors.append(5)
            # prior suspicious email with matching rdns/domain within window?
            rdns = (n.get("rdns") or "").lower().strip(".") if n.get("rdns") else None
            matched_email = []
            if rdns:
                # exact or suffix domain match to email URL domains
                for dom, lst in idx_email_by_domain.items():
                    if dom == rdns or domain_suffix_hit(rdns, {dom}):
                        matched_email += lst
                if matched_email:
                    evid += [("email", me) for me in matched_email[:2]]
                    factors.append(10)
            score = score_incident(base, factors)
            if score >= min_score:
                incidents.append(make_incident(
                    kind="C2_CONNECTION",
                    score=score,
                    ioc=[{"type":"ip","value":ip, **IOC.ctx_ip.get(ip, {})}],
                    entities={"pid": pid, "exe": n.get("exe"), "name": n.get("name"), "ip": ip, "rdns": rdns},
                    evidence=evid
                ))

    # 2) Malware hash activity (file and/or process)
    for h, flist in idx_file_by_hash.items():
        in_ioc = h in IOC.hashes
        base = 50 if in_ioc else 35
        evid = [("file", f) for f in flist[:3]]
        factors = [30] if in_ioc else []
        # process using same hash?
        if h in idx_proc_by_hash:
            evid += [("process", p) for p in idx_proc_by_hash[h][:3]]
            factors.append(10)
        score = score_incident(base, factors)
        if score >= min_score:
            inc_ioc = [{"type":"hash","value":h, **IOC.ctx_hash.get(h, {})}] if in_ioc else []
            incidents.append(make_incident(
                kind="MALWARE_HASH_ACTIVITY",
                score=score,
                ioc=inc_ioc,
                entities={"hash": h},
                evidence=evid
            ))

    # 3) Phish click suspected: email URL domain seen in outbound connections (rdns)
    for dom, elist in idx_email_by_domain.items():
        # any rdns that equals or suffix-matches this domain?
        rel_nets = idx_net_by_domain.get(dom, [])[:]
        # also suffix matches
        for rdns_name, nlist in idx_net_by_domain.items():
            if rdns_name != dom and domain_suffix_hit(rdns_name, {dom}):
                rel_nets += nlist
        if not rel_nets:
            continue
        for e in elist[:2]:
            factors = []
            evid = [("email", e)]
            # if ML says Likely Phish, boost
            ml = (e.get("ml") or {})
            if ml.get("label") == "Likely Phish":
                factors.append(15)
            # if any exact URL is in IOC URLs or domain in IOC domains, boost
            url_hits = []
            for u in e.get("urls", []) or []:
                if u in IOC.urls:
                    url_hits.append(("url", u))
                try:
                    from urllib.parse import urlparse
                    host = urlparse(u).netloc.lower()
                except Exception:
                    host = None
                if host and domain_suffix_hit(host, IOC.domains):
                    url_hits.append(("domain", host))
            if url_hits:
                factors.append(15)
            # add a couple of related net conns as evidence
            evid += [("network", n) for n in rel_nets[:3]]
            base = 40
            score = score_incident(base, factors)
            if score >= min_score:
                ioc_list = []
                for t, v in url_hits[:2]:
                    ctx = (IOC.ctx_url.get(v) if t == "url" else IOC.ctx_dom.get(v, {}))
                    if t == "domain": ioc_list.append({"type":"domain","value":v, **ctx})
                    else: ioc_list.append({"type":"url","value":v, **(ctx or {})})
                incidents.append(make_incident(
                    kind="PHISH_CLICK_SUSPECTED",
                    score=score,
                    ioc=ioc_list,
                    entities={"email_subject": (e.get("headers") or {}).get("subject"), "email_from": (e.get("headers") or {}).get("from"), "domain": dom},
                    evidence=evid
                ))

    # 4) Execution from suspicious email attachment (hash overlap)
    for e in emails:
        attach_hashes = [a.get("sha256") for a in (e.get("attachments") or []) if a.get("sha256")]
        if not attach_hashes:
            continue
        for h in attach_hashes:
            evid = [("email", e)]
            in_ioc = h in IOC.hashes
            base = 55 if in_ioc else 45
            factors = [20] if in_ioc else []
            # file scanner saw it?
            if h in idx_file_by_hash:
                evid += [("file", f) for f in idx_file_by_hash[h][:2]]
                factors.append(10)
            # process running with same hash?
            if h in idx_proc_by_hash:
                evid += [("process", p) for p in idx_proc_by_hash[h][:2]]
                factors.append(15)
            score = score_incident(base, factors)
            if score >= min_score:
                ioc_list = [{"type":"hash","value":h, **IOC.ctx_hash.get(h, {})}] if in_ioc else []
                incidents.append(make_incident(
                    kind="EXECUTION_FROM_EMAIL_ATTACHMENT",
                    score=score,
                    ioc=ioc_list,
                    entities={"hash": h, "email_subject": (e.get("headers") or {}).get("subject")},
                    evidence=evid
                ))

    # sort by score desc, time desc
    incidents.sort(key=lambda inc: (inc["score"], inc["timestamp"]), reverse=True)
    return incidents

def compact_event(ev: dict, source: str) -> dict:
    # keep just the essentials for evidence
    keep = {"timestamp": ev.get("timestamp")}
    if source == "network":
        keep.update({"pid": ev.get("pid"), "name": ev.get("name"), "exe": ev.get("exe"),
                     "raddr": ev.get("raddr"), "raddr_ip": ev.get("raddr_ip"), "rdns": ev.get("rdns"),
                     "status": ev.get("status") or ev.get("state")})
    elif source == "process":
        keep.update({"pid": ev.get("pid"), "name": ev.get("name"), "exe": ev.get("exe"),
                     "hash": ev.get("hash"), "status": ev.get("status")})
    elif source == "file":
        keep.update({"path": ev.get("path") or ev.get("file_path"),
                     "sha256": ev.get("sha256") or ev.get("hash"), "status": ev.get("status") or ev.get("ioc_status")})
    elif source == "email":
        hdr = ev.get("headers") or {}
        keep.update({"subject": hdr.get("subject"), "from": hdr.get("from"),
                     "urls": ev.get("urls", [])[:5], "ml": ev.get("ml")})
    return {"source": source, "data": keep}

def make_incident(kind: str, score: int, ioc: list[dict], entities: dict, evidence: list[tuple[str, dict]]):
    ts = now_iso()
    inc = {
        "timestamp": ts,
        "kind": kind,
        "score": score,
        "ioc": ioc,
        "entities": entities,
        "evidence": [compact_event(ev, src) for (src, ev) in evidence]
    }
    # write to analyzer log
    if VERBOSE or score >= MIN_SCORE:
        print(f"[INCIDENT][{score}] {kind} — {entities}")
    log_jsonl(inc)
    return inc

# ---------------- CLI ----------------
def main():
    parser = argparse.ArgumentParser(description="Threat intelligence correlator")
    parser.add_argument("--hours", type=int, default=WIN_HOURS, help="How far back to correlate")
    parser.add_argument("--min-score", type=int, default=MIN_SCORE, help="Minimum score to emit")
    parser.add_argument("--no-response", action="store_true", help="Do not write response.json")
    args = parser.parse_args()

    incidents = correlate(hours=args.hours, min_score=args.min_score)

    # optional compact response.json for dashboards
    if WRITE_RESP and not args.no_response:
        top = []
        for inc in incidents[:20]:
            top.append({
                "time": inc["timestamp"],
                "kind": inc["kind"],
                "score": inc["score"],
                "ioc": inc.get("ioc", [])[:3],
                "entities": inc.get("entities", {})
            })
        try:
            with open(RESPONSE_FN, "w", encoding="utf-8") as f:
                json.dump({"updated": now_iso(), "incidents": top}, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    print(f"[*] Correlation complete. Incidents: {len(incidents)}")

if __name__ == "__main__":
    main()
