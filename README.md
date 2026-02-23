# Autonomous Self-Learning Behavior IDS

A real-time, web-hosted behavioral IDS with online learning, persistent long-term memory, and drift classification.

This project is designed for **continuous operation**, not one-shot offline training.

## What this system does

- Learns normal network behavior incrementally on every sample.
- Keeps long-term memory on disk and reloads it after restart.
- Detects low-and-slow exfiltration (for example, near-constant ~1MB/hour patterns).
- Detects concept drift and classifies it as:
  - `benign_shift` (environment-wide normal change, such as a new cloud backup service), or
  - `malicious_intrusion` (concentrated risky drift, with temporary learning freeze to reduce poisoning risk).
- Exposes a web dashboard and API server (FastAPI) with live updates over Server-Sent Events (SSE).

## Architecture

- `backend/learning.py`: Online learning engine, anomaly scoring, low-slow detection, drift classification.
- `backend/collector.py`: Cross-OS host telemetry collector (uses `psutil` when installed).
- `backend/service.py`: Real-time loop, persistence loop, live event streaming.
- `backend/persistence.py`: Persistent state and model snapshots.
- `backend/api.py`: FastAPI routes + static hosting.
- `frontend/`: Browser dashboard.

## Online-learning strategy

- Preferred backend: [River](https://riverml.xyz/) (`HalfSpaceTrees` + `ADWIN` drift detector).
- Automatic fallback backend: built-in incremental z-score + rolling drift detector when River is unavailable.
- No terminal-only workflow is required: use the browser dashboard.

## Quick start

1. Create and activate a virtual environment.

```bash
cd autonomous-behavior-ids
python3 -m venv .venv
source .venv/bin/activate
```

2. Install dependencies.

```bash
pip install -r requirements.txt
```

3. Run the web server.

```bash
python3 main.py
```

4. Open:

- [http://127.0.0.1:5088](http://127.0.0.1:5088)

## Troubleshooting

- Error: `ModuleNotFoundError: No module named 'uvicorn'` (or `fastapi`)
  - Cause: running with a Python environment that does not have dependencies installed.
  - Fix:

```bash
cd autonomous-behavior-ids
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python main.py
```

- If you intentionally do not use `.venv`, ensure your system `python3` has `fastapi`, `uvicorn`, and `pydantic`.

## API

- `GET /api/health`
- `GET /api/config`
- `GET /api/snapshot`
- `GET /api/summary`
- `GET /api/alerts?limit=50`
- `GET /api/drift?limit=50`
- `GET /api/scenarios`
- `POST /api/inject`
- `POST /api/simulate`
- `POST /api/reset`
- `GET /api/stream` (SSE)

## Scenario validation (from UI or API)

- `low_slow`: replays long-duration hourly exfil pattern.
- `benign_shift`: replays organization-wide behavior change.
- `intrusion`: replays concentrated high-volume exfil anomaly.

## Cross-OS notes

- Works on macOS, Linux, and Windows.
- Live host telemetry requires `psutil`.
- If host collection is unavailable, service remains online and accepts `POST /api/inject` and `POST /api/simulate`.

## Production deployment notes

- Set `IDS_HOST=0.0.0.0` and run behind a reverse proxy (Nginx/Traefik/Caddy).
- Persist `./data` on durable storage (volume) so memory survives redeploys.
- Run at least one warm-up day in observe-only mode before enabling blocking or response automation.
- Keep drift events and low-slow alerts integrated with SIEM/SOAR for triage workflows.

## Configuration

Environment variables are documented in `.env.example`.

## Tests

```bash
cd autonomous-behavior-ids
PYTHONPATH=. python3 -m unittest discover -s tests -p 'test_*.py'
```
