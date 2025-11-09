# Forensic Agent

Modular cyber forensics and threat-intel lab that monitors Linux hosts without
interfering with them. Collectors stream JSONL telemetry, ML scorers enrich the
signals, and the FastAPI dashboard visualizes alerts in real time.

## Repository Layout
- `modules/` — process/file/network/persistence collectors, ML scorers, IOC
  updaters, and alert dispatch logic. Each module runs via `python -m modules.<name>`.
- `scripts/run_agent.py` — orchestrates IOC refresh, launches monitors, and
  coordinates analytic passes end-to-end.
- `datasets/` — sanitized inbox samples (`emails/`) plus IOC seed files/SQLite
  cache. Replace with your own lab data before live testing.
- `models/` — drop serialized ML artifacts alongside the code to keep model/code
  revisions in lockstep.
- `web/` — FastAPI API + static dashboard assets.
- `logs/` — runtime JSONL outputs (kept empty in source control; populated only
  during local runs).

## Getting Started
1. `python -m venv .venv && source .venv/bin/activate`
2. `pip install -r requirements.txt`
3. `python scripts/run_agent.py` to pull IOCs and launch collectors, or
   `uvicorn web.api:app --reload` to serve the dashboard against live logs.

## Configuration Notes
- Update `config.json` before production use: set `imap_user`, enable/disable IOC
  feeds, point `scan_locations` to the directories you actually monitor, and
  store secrets via environment variables (e.g., `IMAP_PASSWORD`).
- Keep `logs/` and `datasets/` free of personal data. Use the bundled sample
  emails only for smoke tests, and scrub the directory before committing real
  captures.
- ML models are referenced via the `*_ml_model` keys; replace the placeholder
  paths with artifacts from `models/` when training new classifiers.

## Data Hygiene
This repo intentionally ships with sanitized fixtures:
- `config.json` references a placeholder IMAP account and carries empty API key
  strings.
- `datasets/emails/` only contains synthetic benign/phishing samples and a short
  README describing how to inject your own exports.
- `logs/` holds a README instead of live telemetry. Generate fresh logs locally
  if you need to share reproductions.

Always review diffs for secrets before pushing to GitHub, especially when IOC
feeds, alert routing, or mailbox integrations are involved.
