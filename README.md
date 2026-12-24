# ShipSafe

**AI writes the code. ShipSafe checks it before you ship it.**

> Status: skeleton. The backend, password login and React frontend run together
> on port 8080. No scanners exist yet. See
> [docs/ShipSafe-Blueprint.md](docs/ShipSafe-Blueprint.md) for the plan.

## What exists now
- FastAPI backend with `GET /api/health`, `POST /api/login`, `POST /api/logout`,
  `GET /api/session` and `GET /api/protected/ping`.
- Password login through `APP_PASSWORD`, with an HttpOnly session cookie and a
  per-address limit on failed attempts.
- React + TypeScript + Vite + Tailwind frontend, built and served by the same
  process on `0.0.0.0:8080`.

## Run it
```bash
# 1. Backend dependencies (pinned in backend/requirements.txt)
python3 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements.txt

# 2. Frontend build (pinned in frontend/package.json and package-lock.json)
cd frontend && npm ci && npm run build && cd ..

# 3. Start the server
cd backend
APP_PASSWORD='choose-a-long-password' ../.venv/bin/python -m app.main
```

Open `http://<host>:8080/` and log in with `APP_PASSWORD`.
`GET /api/health` needs no login, so a Load Balancer probe can use it.

Copy `.env.example` to `.env` for local settings. `.env` is ignored by git.

## Tests
```bash
cd backend && ../.venv/bin/python -m pytest
```
The static-serving tests need `frontend/dist`, so build the frontend first.

## Verdicts
| Verdict | Meaning |
|---|---|
| Do not ship | A critical or high finding exists |
| Review before shipping | Only medium or low findings |
| No known issues found | All checks finished with no findings |
| Scan incomplete | A check failed or files were skipped, with no high finding |

ShipSafe never says "safe" or "secure". A clean scan only covers what ShipSafe checks.

## Stack
React, TypeScript, Vite, Tailwind, Python, FastAPI, SQLite, Semgrep (planned).

## Safety
- ShipSafe reads code. It never runs it and never installs its packages.
- Keep keys and passwords in `.env`, which is ignored by git.
- A leaked secret must be changed at its provider. Deleting it from code is not enough.

## Documentation
- [Blueprint](docs/ShipSafe-Blueprint.md) - source of truth
- [Project overview](docs/ShipSafe-Complete.pdf)
- [Build prompts](docs/ShipSafe-Prompts.md)
- [Puku field report](docs/PUKU_FIELD_REPORT.md)
- [Agent rules](AGENTS.md)
