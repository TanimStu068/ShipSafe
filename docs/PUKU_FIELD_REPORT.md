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
