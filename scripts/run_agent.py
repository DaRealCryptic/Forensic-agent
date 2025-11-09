import sys
import os
import subprocess
import importlib
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules import process_monitor, file_scanner, email_parser, network_monitor, browser_analyzer, vuln_scanner, threat_intel

def run_all():
    print("=== Starting Forensic Agent ===")

    try:
        # Step 1: Refresh IOC database
        print("[*] Updating IOC database before starting agents...")
        ioc_updater = importlib.import_module("modules.ioc_updater")
        ioc_updater.init_db()
        ioc_updater.update_feodo()
        ioc_updater.update_urlhaus()
        ioc_updater.update_malwarebazaar()
        print("[+] IOC database updated successfully.\n")

        # Step 2: Run sequential tasks
        process_monitor.monitor_processes(iocs=[])  # Placeholder for IOCs

        # Step 3: Start background tasks
        subprocess.Popen(["python3", "-m", "modules.file_scanner"])
        subprocess.Popen(["python3", "-m", "modules.network_monitor"])
        subprocess.Popen(["python3", "-m", "modules.system_info"])

        # Step 4: Run analysis tasks
        email_parser.parse_emails()      # Generates email_parser.jsonl
        threat_intel.analyze_logs()      # Analyzes email_parser.jsonl
        browser_analyzer.analyze_browser()
        vuln_scanner.scan_vulnerabilities()

        print("=== Forensic Agent Finished ===")

    except Exception as e:
        print(f"!!! Error in Forensic Agent: {e}")
        raise

if __name__ == "__main__":
    run_all()
