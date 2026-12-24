# ShipSafe

**AI writes the code. ShipSafe checks it before you ship it.**

> Status: in progress. The backend, password login and React frontend run
> together on port 8080. Safe intake and three of the four scanners work:
> secrets, packages and known vulnerabilities. The risky-code scanner is not
> built yet, so a scan with no findings still reports "Scan incomplete". See
> [docs/ShipSafe-Blueprint.md](docs/ShipSafe-Blueprint.md) for the plan.

## What exists now
- FastAPI backend with `GET /api/health`, `POST /api/login`, `POST /api/logout`,
  `GET /api/session` and `GET /api/protected/ping`.
- Password login through `APP_PASSWORD`, with an HttpOnly session cookie and a
  per-address limit on failed attempts.
- React + TypeScript + Vite + Tailwind frontend, built and served by the same
  process on `0.0.0.0:8080`.
- Intake that accepts only `https://github.com/<owner>/<repo>` or a ZIP, blocks
  path tricks and symlinks, and enforces size, file-count and time limits.
- Secrets scanner (patterns plus a randomness check) that stores only masked
  snippets, so a full secret never reaches the database, logs or API.
- Package scanner that reads `package.json` and `requirements.txt` and checks
  each dependency against the public npm registry and PyPI: not found, version
  missing, very new, name close to a popular package, install script.
- Vulnerability scanner that queries OSV for pinned versions and reports each
  advisory with its identifier and severity.
- Every registry and OSV call has a timeout and is cached. A network failure
  marks that scanner as failed, so the verdict becomes "Scan incomplete" and
  never a clean result.
- Verdict logic for the four blueprint verdicts.
- `POST /api/scans`, `GET /api/scans/{id}`, `GET /api/history`, stored in SQLite.
- `scripts/make_demo.py`, which generates a deliberately flawed app in
  `demo-app/` (ignored by git) without installing or running anything.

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
The package and vulnerability tests use recorded responses in
`backend/tests/fixtures/` and never touch the network.

## Demo app
```bash
python3 scripts/make_demo.py          # writes demo-app/
cd demo-app && zip -r ../demo.zip . && cd ..
```
Then scan it with curl (there is no upload screen in the frontend yet):
```bash
curl -c cookies.txt -X POST http://127.0.0.1:8080/api/login \
  -H 'Content-Type: application/json' -d '{"password":"<APP_PASSWORD>"}'
curl -b cookies.txt -X POST http://127.0.0.1:8080/api/scans -F 'upload=@demo.zip'
```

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
