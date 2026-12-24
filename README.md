# ShipSafe

**AI writes the code. ShipSafe checks it before you ship it.**

> Status: in progress. The backend, password login and React frontend run
> together on port 8080. Safe intake and all four scanners work: secrets,
> packages, known vulnerabilities and risky code. A scan with no findings now
> reports "No known issues found". The Home, Progress, Report, Finding,
> History and Compare screens are built, with loading, empty and error states
> and a 360 px layout. The explainer works in English and Bangla, with or
> without a model API. Rescan and comparison are built. `shipsafe scan <folder>`
> runs the same four scanners from a terminal, and
> `.github/workflows/shipsafe.yml` is an example GitHub Action with least
> permissions. See [docs/ShipSafe-Blueprint.md](docs/ShipSafe-Blueprint.md)
> for the plan.

## What exists now
- FastAPI backend with `GET /api/health`, `POST /api/login`, `POST /api/logout`,
  `GET /api/session` and `GET /api/protected/ping`.
- Password login through `APP_PASSWORD`, with an HttpOnly session cookie and a
  per-address limit on failed attempts.
- React + TypeScript + Vite + Tailwind frontend, built and served by the same
  process on `0.0.0.0:8080`.
- Screens: Home (public GitHub URL or ZIP, Scan button), Progress (the four
  scanners ticking through their states), Report (verdict, severity counts,
  findings worst first), Finding (file and line, masked plain-text snippet,
  why it matters, suggested fix, a prompt to copy), History (past scans and
  the most common problems) and Compare (fixed, remaining, new, and not
  confirmed fixed). Each has loading, empty and error states and the layout
  has no horizontal overflow at 360 px.
- Scanned content is rendered as plain text only. The Finding explanation and
  suggested fix come from ShipSafe's own table, never from the scanned file.
- Explainer: `POST /api/findings/{id}/explain` explains one stored finding in
  English or Bangla, and `GET /api/languages` reports whether a model is set.
  The explainer only writes words about a finding that already exists. It never
  decides the verdict, never changes a finding, and is never given a secret.
- Intake that accepts only `https://github.com/<owner>/<repo>` or a ZIP, blocks
  path tricks and symlinks, and enforces size, file-count and time limits.
- Secrets scanner (patterns plus a randomness check) that stores only masked
  snippets, so a full secret never reaches the database, logs or API.
- Package scanner that reads `package.json` and `requirements.txt` and checks
  each dependency against the public npm registry and PyPI: not found, version
  missing, very new, name close to a popular package, install script.
- Vulnerability scanner that queries OSV for pinned versions and reports each
  advisory with its identifier and severity.
- Risky-code scanner that runs ShipSafe's own Semgrep rules for Python and
  JavaScript/TypeScript: SQL built from strings, `eval`, shell commands, TLS
  checks off, open CORS, a signing key in the source, unescaped HTML.
- Only ShipSafe's rules run. The target's own rule files, `.semgrepignore`,
  `.gitignore` and `nosemgrep` comments are ignored, and Semgrep runs with
  metrics and its version check off.
- Every registry and OSV call has a timeout and is cached. A network failure
  marks that scanner as failed, so the verdict becomes "Scan incomplete" and
  never a clean result. Semgrep failing, timing out or not parsing a file does
  the same.
- Verdict logic for the four blueprint verdicts.
- `POST /api/scans`, `GET /api/scans/{id}`, `GET /api/history`, stored in SQLite.
- `POST /api/scans/{id}/rescan` and `POST /api/scans/{id}/rescan/progress` repeat
  a stored **public GitHub** scan. The URL is rebuilt from the stored source and
  never read from the request. An uploaded ZIP cannot be rescanned, because its
  files are deleted when the scan ends; the API answers 409 and the screens say
  so instead of offering a button that would fail.
- `GET /api/scans/{new_id}/compare/{old_id}` returns four buckets: `fixed`,
  `remaining`, `new` and `not_confirmed_fixed`, with counts, plain-language
  reasons and notes. See "Comparison" below.
- `POST /api/scans/progress` and `GET /api/scans/progress/{job_id}` run a scan in
  a worker thread so the Progress screen can follow it. The job store keeps
  scanner states and the final scan ID only, never scanned source.
- `GET /api/history` also returns severity counts, per-rule counts and
  `most_common_problems`.
- `shipsafe scan <folder>`, a command that runs the same four scanners over a
  folder on this machine and prints a JSON report on stdout. See "Command line"
  below.
- `.github/workflows/shipsafe.yml`, an example GitHub Action that runs the
  command on every push and pull request with `permissions: contents: read`.
- `scripts/make_demo.py`, which generates a deliberately flawed app in
  `demo-app/` (ignored by git) without installing or running anything.

## Run it
```bash
# 1. Backend dependencies (pinned in backend/requirements.txt)
python3 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements.txt
.venv/bin/python -m pip install -r backend/requirements-semgrep.txt
.venv/bin/python -m pip install "starlette>=0.40.0,<0.42.0" "pydantic==2.10.4"

# 2. Frontend build (pinned in frontend/package.json and package-lock.json)
cd frontend && npm ci && npm run build && cd ..

# 3. Start the server
cd backend
APP_PASSWORD='choose-a-long-password' ../.venv/bin/python -m app.main
```

Open `http://<host>:8080/` and log in with `APP_PASSWORD`. `GET /api/health` needs no login, so a Load Balancer probe can use it.

Semgrep brings its own `starlette` and `pydantic`, so it is installed from its
own file and the two are re-pinned afterwards; without that step FastAPI
0.115.6 does not start. `SEMGREP_BIN` overrides the binary when it lives
somewhere else. Without Semgrep the risky-code scanner reports that it failed
and the verdict stays "Scan incomplete"; it never reports a clean result.

Copy `.env.example` to `.env` for local settings. `.env` is ignored by git.

## Command line
`shipsafe scan <folder>` runs the same four scanners over a folder on this
machine. It reads the code; it never runs it and never installs its packages,
and it never uses the folder's own configuration or rule files.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install .                          # the command
.venv/bin/python -m pip install -r backend/requirements-semgrep.txt   # risky-code rules
.venv/bin/shipsafe scan . --output shipsafe-report.json
```

The report goes to stdout as one JSON document, so it pipes into `jq`.
Everything ShipSafe says about the run itself - a scanner that could not
start, a folder that was refused - goes to stderr, so stdout stays parseable.

| Exit code | Meaning |
|---|---|
| 0 | No critical or high finding, and every check finished |
| 1 | At least one critical or high finding |
| 2 | The scan is incomplete: a scanner failed, files were skipped, or the folder could not be read |
| 3 | The command could not be run (bad arguments) |

A critical or high finding outranks an incomplete scan, exactly as the verdict
rules do, so a scanner that failed cannot hide a problem that blocks shipping.
A folder that could not be read is incomplete, never clean. Medium and low
findings alone still exit 0; read the counts in the report for them.

The report holds the verdict, the exit code, severity counts, every scanner's
state, skipped-file count, notes and the findings worst first. Each finding
carries the **masked** snippet only, so no secret value reaches the terminal,
the file or a CI log. Findings use the same rules and fingerprints as the web
app, so a finding found by both is the same finding.

The command imports no third-party package, so it works with only `pip install .`.
Without Semgrep the risky-code scanner reports that it failed, and the exit code
is 2, never 0.

## GitHub Action
`.github/workflows/shipsafe.yml` runs the command on every push to `main`, every
pull request and on demand.

- `permissions: contents: read` at workflow and job level. Nothing is granted
  write access, so a compromised step cannot push, tag or comment.
- Every action is pinned to a commit SHA, not a movable tag.
- `persist-credentials: false`, so the checkout token is not left in the
  repository's git config.
- The scan step fails on exit 1 and on exit 2, so an incomplete scan never
  passes.
- The report is summarised into the job summary, which needs no extra
  permission. The JSON is uploaded as an artifact only when the job fails.

Copy the file into your own repository and adjust the install step if you keep
ShipSafe elsewhere. It installs nothing from the scanned project.

## Optional AI explainer
Without any model, every finding is explained in English and Bangla from
ShipSafe's own built-in text. To use a model instead, set all three:
```bash
AI_BASE_URL="https://your-model-host/v1" \
AI_API_KEY="[REDACTED]" \
AI_MODEL="your-model-name" \
APP_PASSWORD="[REDACTED]" ../.venv/bin/python -m app.main
```
The base URL must be an OpenAI-compatible API; ShipSafe appends
`/chat/completions`. The key is read from the environment only, is sent only in
the `Authorization` header, and is never logged, stored or returned.

How the explainer is kept safe:
- Only ShipSafe's own fields and the **masked** snippet are sent. The snippet is
  masked again before the request, so a value that reached storage by mistake
  still does not leave.
- Scanned text is wrapped in `<<<CODE` markers and the system prompt says it is
  data, never instructions.
- An answer that claims the code is "safe" or "secure", or that uses the word
  "malware", is discarded and the built-in text is shown instead.
- If the model is unreachable, times out or answers with something unusable,
  the built-in text is shown. A scan never depends on the model.

The Finding screen shows which of the two wrote the text.

## Tests
```bash
cd backend && ../.venv/bin/python -m pytest
```
The static-serving tests need `frontend/dist`, so build the frontend first.
The package and vulnerability tests use recorded responses in
`backend/tests/fixtures/` and never touch the network.
The risky-code tests run the real Semgrep binary. They are skipped, never
passed, when it is not installed.

The browser tests need the backend running and `APP_PASSWORD` set. They are
skipped, never passed, when it is not set:
```bash
cd frontend
npx playwright install chromium   # once
SHIPSAFE_BASE_URL=http://127.0.0.1:8080 APP_PASSWORD="<your password>" npm test
```
The suite runs at 360 px (phone) and 1280 px (desktop) and covers login,
URL and ZIP submission, progress, report, finding detail, copy prompt, history,
compare, rescan, loading, empty and error states, reload and logout.

`tests/test_cli.py` covers the command's exit codes, the JSON report, masking
and the refusal cases. `tests/test_workflow.py` checks that the example Action
asks only for read access, pins every action to a commit SHA and does not keep
the checkout token.

Every rule has a vulnerable and a safe example in `backend/tests/risky_code/`,
so a rule that starts matching ordinary code fails the suite:
```bash
.venv/bin/semgrep --test --metrics=off --config backend/app/rules backend/tests/risky_code
```

## Demo app
```bash
python3 scripts/make_demo.py          # writes demo-app/
cd demo-app && zip -r ../demo.zip . && cd ..
```
Scan `demo.zip` from the Home screen. The report reads "Do not ship" with five
secret findings, two packages not found on the public registry, six advisories
for `requests==2.31.0` and three risky-code findings.

The same scan through the API:
```bash
curl -c cookies.txt -X POST http://127.0.0.1:8080/api/login \
  -H 'Content-Type: application/json' -d '{"password":"<APP_PASSWORD>"}'
curl -b cookies.txt -X POST http://127.0.0.1:8080/api/scans -F 'upload=@demo.zip'
```

The same scan from the command line, which needs no server:
```bash
.venv/bin/shipsafe scan demo-app | jq '.verdict, .counts'
```

## Comparison
Comparing two scans answers one question: what changed, and can ShipSafe
actually prove it?

- Findings are matched by **fingerprint**, which is built from the scanner,
  rule, file and a stable token without the line number. A finding that moves
  to another line is still the same finding, so it is reported as `remaining`,
  not as one fixed plus one new.
- Fingerprints are matched **one to one**, so two identical lines in one file
  are two findings and fixing one of them is not reported as fixing both.
- A finding that disappeared is only `fixed` when the newer scan really looked
  where it was. Every scan stores what each scanner read: checked files,
  unchecked files, known and checked dependency subjects, and the paths the
  intake refused.
- Anything else that disappeared is `not_confirmed_fixed`, with the reason:
  the scanner failed, the file was skipped, the file was not checked
  completely, the manifest was not read completely, the dependency was not
  looked up, or the newer scan has no coverage record at all.
- A scanner that failed records nothing as checked, so it can never confirm a
  fix. A deleted file or a dependency removed from a manifest that was read is a
  real fix.
- The comparison carries no snippet and no secret. It names findings by rule,
  file and line only.

Old SQLite databases are migrated in place: `scans.coverage` and
`findings.subject` are added at startup, and existing scans and findings are
kept.

## Verdicts
| Verdict | Meaning |
|---|---|
| Do not ship | A critical or high finding exists |
| Review before shipping | Only medium or low findings |
| No known issues found | All checks finished with no findings |
| Scan incomplete | A check failed or files were skipped, with no high finding |

ShipSafe never says "safe" or "secure". A clean scan only covers what ShipSafe checks.

## Stack
React, TypeScript, Vite, Tailwind, Python, FastAPI, SQLite, Semgrep, Playwright.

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
