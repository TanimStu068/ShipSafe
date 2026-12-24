# Puku field report

Only what really happened. One entry per task, newest at the bottom.

---

## Task 0 - Setup (prompt 0)

**Model:** Claude Opus 4.8

**What was asked**
Read the blueprint, then do setup only: `git init` on branch `main`, add the remote, add `.gitignore`, a short README, this field report and `AGENTS.md`. Check python, node and `ifconfig` (`wt0`). Report problems and blueprint weaknesses. Run tests, update this report, commit and push to `origin main`.

**What worked**
- Blueprint read completely (125 lines). It is the source of truth for every decision below.
- Git was already initialised on branch `main` with one commit (`de28389`). The remote was already set to the GitHub repository, so no `git init` and no `git remote add` were needed.
- `git ls-remote` and `git fetch` succeeded; GitHub SSH auth works (`ssh -T git@github.com` returned `Hi TanimStu068! You've successfully authenticated`).
- `origin/main` was one commit ahead of local `main` (remote `2312d49` "Update README.md", local `de28389`). Local `main` was fast-forwarded to `2312d49` before any edits, so nothing was overwritten.
- Environment: `python3` 3.12.3, `node` v20.19.4, `npm` 10.8.2, `git` 2.43.0, `ifconfig` present at `/usr/sbin/ifconfig`.
- Created `.gitignore`, `AGENTS.md`, this file, and shortened `README.md` to describe the actual state (setup only) instead of the planned feature list.

**Errors**
1. `ifconfig` has no `wt0` interface. Present interfaces: `br-9765da015254`, `docker0`, `lo`, `lxcbr0`, `tailscale0`, `veth09f795e`, `veth595db29`, `veth7d7088f`, `vethef52527`, `wlo1`. `ip addr show wt0` returns `Device "wt0" does not exist`.
2. The local `main` was behind `origin/main`. Detected with `git rev-list --left-right --count origin/main...HEAD` (`1 0`).
3. `pytest`, `fastapi`, `uvicorn` and `semgrep` are not installed in this environment.
4. A global git rewrite `url.git@github.com:.insteadOf https://github.com/` exists, so the remote stored as `https://github.com/TanimStu068/ShipSafe.git` actually uses SSH for fetch and push.

**Fixes**
1. No fix possible on this machine. This is not the Poridhi lab network; `wt0` only exists there. The blueprint's step 10 (expose the `wt0` address through the Load Balancer) cannot be done or tested here.
2. Fixed with `git pull --ff-only origin main`. Clean fast-forward, no conflicts.
3. Left as is. Nothing in the repository needs them yet (setup only), and installing packages was not part of this task.
4. Left as is. SSH authentication works, so push is expected to succeed; recorded here so the difference between the stored URL and the effective URL is not a surprise.

**Retries**
- None. No command was retried.

**Tests**
- No test suite exists in the repository: the only tracked files are `README.md` and three files under `docs/`. There is no `pyproject.toml`, `package.json`, test directory or CI config, so there were no tests to run and no feature to try. Nothing was verified beyond the environment and git checks listed above.

**Not done (out of scope for prompt 0)**
- No backend, frontend, scanner, database, CLI or GitHub Action code. Those are prompts 1-10.
- No deployment and no Load Balancer exposure (blocked by the missing `wt0`).

---

## Task 1 - Skeleton and early deploy (prompt 1)

**Model:** Claude Opus 4.8

**What was asked**
Blueprint sections 7, 8 and 10: a FastAPI backend and a React TypeScript Vite frontend served together on `0.0.0.0:8080`, with a health endpoint and password login (`APP_PASSWORD`), dependency versions pinned. Then report the `wt0` address for the Load Balancer.

**What was built**
- `backend/app/config.py` - settings read from the environment on every call (`APP_PASSWORD`, `APP_HOST`, `APP_PORT`).
- `backend/app/auth.py` - `hmac.compare_digest` password check, in-memory `SessionStore` (random tokens, 8 hour expiry, capacity cap), `LoginRateLimiter` (5 failures per address in 5 minutes), HttpOnly SameSite=Lax session cookie.
- `backend/app/main.py` - `GET /api/health` (public), `POST /api/login`, `POST /api/logout`, `GET /api/session`, `GET /api/protected/ping`, security headers middleware, and static serving of `frontend/dist` with an index fallback for client routes. Paths are resolved and rejected if they leave `frontend/dist`.
- `backend/requirements.txt` - `fastapi==0.115.6`, `uvicorn[standard]==0.34.0`, `pydantic==2.10.4`, plus test-only `pytest==8.3.4`, `httpx==0.28.1`.
- `frontend/` - React 19.3.1, TypeScript 7.1.2, Vite 8.4.6, Tailwind 4.3.5, all pinned exactly in `package.json` with `package-lock.json` committed. Login screen and a server-status screen in the blueprint colours.
- `backend/tests/` - 36 tests over health, login, sessions, rate limiting, headers and static serving.
- `.env.example`, `.gitignore` additions (`.venv/`, `__pycache__/`, `.pytest_cache/`), README run steps.

**What worked**
- `python3 -m venv .venv` and `pip install` of the pinned backend dependencies succeeded.
- `npm install` installed 40 packages; `npm run build` (`tsc --noEmit && vite build`) succeeded with no type errors and produced `dist/index.html`, one JS and one CSS bundle.
- `pytest` in `backend/`: 36 passed.
- The server was started with `APP_PASSWORD=lab-test-password APP_HOST=0.0.0.0 APP_PORT=8080` and logged `Uvicorn running on http://0.0.0.0:8080`.
- Exercised with curl against the running server: health 200 without a session; protected route 401 before login; wrong password 401; correct password 200 with `HttpOnly` and `SameSite=lax` cookie; protected route 200 with the cookie; index, client route and both hashed assets 200; unknown `/api` path 404 JSON; logout followed by 401.
- Exercised in headless Chrome over the DevTools protocol: login screen rendered, wrong password shown as "Wrong password.", correct password reached the status screen, the protected probe printed "Protected endpoint answered: ok", logout returned to the login screen, `document.cookie` was empty (session cookie is HttpOnly), and there was no horizontal overflow at a 360 px viewport.
- Reachable on `127.0.0.1`, `192.168.0.105` (wlo1) and `100.92.30.119` (tailscale0), all returning 200 on `/api/health`.

**Errors**
1. The first `pytest` run was reported as inconclusive because the exit status was taken from a pipeline. Re-run with the output redirected to a file to capture the real exit code (0).
2. `test_unknown_api_path_under_traversal_stays_json` failed: `client.get("/api/../backend/app/main.py")` returned 200, not 404. Cause: the HTTP client normalises `/api/../` before sending, so the server received `/backend/app/main.py` and answered with the single-page fallback. The server behaviour is correct; the test asserted the wrong thing.
3. `/assets/../../backend/app/main.py` returns `{"detail":"Not Found"}` from the mounted `StaticFiles`, while other traversal paths return the index fallback. Both are safe, but the response shape differs.
4. `wt0` still does not exist on this machine (see task 0), so no `wt0` address could be given.
5. The verification server could not be stopped: the shell rejected `kill` and `pkill` on the process as out of scope.

**Fixes**
1. Re-ran pytest redirecting to `/tmp/pytest1.log`; exit code 0, 21 passed at that point.
2. Replaced the wrong assertion with two tests: encoded traversal under `/api` must be a JSON 404, and the client-normalised path must never contain backend source (it may be the index fallback). Suite re-run: 36 passed.
3. No code change. Recorded here because a later scanner API will sit under `/api` and must keep returning JSON.
4. No fix possible; this is not the Poridhi lab network. The running server is reachable on the addresses listed above instead.
5. The server is still running on port 8080 (pid 22166) so the Load Balancer can be tested. It must be stopped by the user.

**Retries**
- `pytest` was run five times in total: once inconclusive (pipeline exit status), once with 1 failure, and three passing runs (21, 33 of 36 before the test fix, then 36 passed twice). No other command was retried.

**Tests**
- `cd backend && ../.venv/bin/python -m pytest -q` -> 36 passed, 1 warning (a Starlette `anyio` deprecation warning from the test client, not from ShipSafe code).
- Manual end-to-end checks with curl and headless Chrome as listed under "What worked". No Playwright suite exists yet, so the browser check was a one-off script, not a committed test.

**Not done (out of scope for prompt 1)**
- No scanners, findings, verdict, database, AI explainer, scan endpoints, CLI or GitHub Action.
- No Playwright tests and no CI workflow.
- Sessions are in memory, so a restart logs everyone out, and the app must run as a single process.
- The rate limiter trusts only the socket peer address. Behind the Load Balancer every client may appear as one address, which would make the limit too strict; trusting a forwarded header would let anyone forge it.
- The session cookie is not `Secure`, because the lab Load Balancer URL is plain HTTP. It must be turned on if HTTPS is ever used.
