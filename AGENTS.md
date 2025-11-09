# Repository Guidelines

Forensic Agent is a modular, autonomous cyber forensics and threat intelligence framework that observes, enriches, and correlates Linux system activity without interfering with it.

## Project Structure & Module Organization
- `modules/` holds the collectors and ML scorers (process, file, network, persistence); each module supports `python -m modules.<name>`.
- `scripts/run_agent.py` orchestrates a full cycle: IOC refresh, monitor launch, analytic passes.
- `datasets/` keeps sample inboxes, IOC feeds, and the SQLite IOC cache; `models/` stores serialized ML artifacts versioned with the code.
- `IMAP_SETUP.md` documents the credentials/environment needed for the IMAP ingest module.
- `logs/` receives JSONL telemetry; prune oversized files before sharing or committing.
- `web/` exposes the FastAPI dashboard, with UI assets in `web/static/` and the landing page in `web/index.html`.

## Build, Test, and Development Commands
- `python -m venv .venv && source .venv/bin/activate` — create an isolated Python environment.
- `pip install -r requirements.txt` — install agent, ML, and FastAPI dependencies.
- `python scripts/run_agent.py` — refresh IOC feeds and start all collectors end-to-end.
- `uvicorn web.api:app --reload` — serve the dashboard locally against live log files.

## Coding Style & Naming Conventions
- Follow PEP 8 with 4-space indentation and `snake_case` functions; reserve `CamelCase` for classes and enums.
- Prefer structured logging (existing JSONL appenders or `logging`) over new `print` statements.
- Keep configuration lookups centralized via `config.json`; expose overrides through parameters instead of hard-coded paths.
- Add type hints where practical and mirror the surrounding module's style when extending features.

## Testing Guidelines
- Target PyTest; place suites under `tests/` mirroring module names (e.g., `tests/test_process_monitor.py`).
- Seed fixtures with items from `datasets/` and stub external feeds to avoid network calls.
- For ML updates, include smoke tests that load the relevant artefacts from `models/` and assert threshold behavior.

## Commit & Pull Request Guidelines
- Use imperative, <=72-character commit subjects (e.g., `Tighten network IOC filter`) with optional body bullets for context or risk.
- Reference tracker IDs or incident cases in commit bodies; call out config changes and required follow-up tasks.
- Pull requests should summarize agent impact, list manual verification steps, and attach sanitized log excerpts or UI screenshots when relevant.
- Provide a rollback note whenever touching IOC ingestion, alert dispatching, or long-running background tasks.

## Security & Configuration Tips
- Never commit real API keys; keep sensitive overrides in environment variables such as `IMAP_PASSWORD` and document required secrets in PRs.
- Audit `config.json` diffs for accidental secrets and keep sample defaults safe for offline testing.
